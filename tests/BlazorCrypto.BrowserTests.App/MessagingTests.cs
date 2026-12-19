using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using BlazorCrypto.Messaging;
using BlazorCrypto.Messaging.Internal;
using BlazorCrypto.Messaging.Serialization;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.BrowserTests.App;

public sealed record ChatMessage(string Text);

public sealed record PhotoChat(string Text, Attachment? Photo);

[JsonSerializable(typeof(ChatMessage))]
[JsonSerializable(typeof(PhotoChat))]
internal sealed partial class MessagingJson : JsonSerializerContext;

/// <summary>Seal/open tests for BlazorCrypto.Messaging against the browser's real Web Crypto implementation.</summary>
internal sealed class MessagingTests(ICrypto crypto, CipherSuite suite)
{
    /// <summary>Header + fixed inner fields + body framing + tag: 177 bytes for suite 1, 210 for P-256.</summary>
    private static int Overhead(CipherSuite suite) => MessageFormat.MinMessageLength(suite);

    private static readonly DateTimeOffset Now = new(2026, 12, 19, 10, 30, 15, 123, TimeSpan.Zero);

    private readonly SecureMessenger messenger = Create(crypto);

    private PrivateIdentity? alice;
    private PrivateIdentity? bob;
    private PrivateIdentity? carol;

    private PrivateIdentity Alice => alice!;

    private PrivateIdentity Bob => bob!;

    private PrivateIdentity Carol => carol!;

    public IEnumerable<(string Name, Func<Task> Test)> All()
    {
        yield return ("the suite is supported in Chromium", Support);
        yield return ("CreateIdentityAsync: keys, fingerprint and extractability", CreateIdentity);
        yield return ("seal/open: text round trip with expected sender", RoundTrip);
        yield return ("seal/open: sender resolver and unknown senders", Resolver);
        yield return ("seal: every message has a new ID and ephemeral key", Fresh);
        yield return ("open: the wrong recipient cannot open", WrongRecipient);
        yield return ("spec: a sealed message opens step by step with raw Web Crypto (design section 6)", SpecConformance);
        yield return ("open: every changed byte is rejected with the right error", Tampering);
        yield return ("open: every truncation is rejected", Truncation);
        yield return ("open: a message re-sealed to a third party fails verification", ReSealToThirdParty);
        yield return ("open: non-zero padding is rejected; the signature covers the header", Padding);
        yield return ("seal: Padmé padding gives the padded length and opens", Padme);
        yield return ("size cap applies when sealing and opening", SizeCap);
        yield return ("suites: mixing suites throws", Suites);
        yield return ("custom serializer: attachments round trip (1 MB)", Attachments);
        yield return ("JSON: an Attachment property travels as raw bytes", JsonAttachment);
        yield return ("JSON: a 20 MiB message (the maximum) seals and opens; one byte more is refused", MaximumSize);
        yield return ("disposed identities throw ObjectDisposedException", Disposed);
    }

    private static SecureMessenger Create(ICrypto crypto, int maxMessageSize = SecureMessagingOptions.DefaultMaxMessageSize) =>
        new(crypto, Options.Create(new SecureMessagingOptions { TimeProvider = new FixedTime(Now), MaxMessageSize = maxMessageSize }));

    private async Task EnsureIdentitiesAsync()
    {
        alice ??= await messenger.CreateIdentityAsync(suite, extractable: false);
        bob ??= await messenger.CreateIdentityAsync(suite, extractable: false);
        carol ??= await messenger.CreateIdentityAsync(suite, extractable: false);
    }

    private Task<SealedMessage> SealAsync(string text, PrivateIdentity from, PrivateIdentity to, SealOptions? options = null) =>
        messenger.SealAsync(new ChatMessage(text), MessagingJson.Default.ChatMessage, from, to.PublicIdentity, options);

    private Task<OpenedMessage<ChatMessage>> OpenAsync(ReadOnlyMemory<byte> data, PrivateIdentity recipient, PrivateIdentity expectedSender) =>
        messenger.OpenAsync(data, new JsonMessageSerializer<ChatMessage>(MessagingJson.Default.ChatMessage), recipient, expectedSender.PublicIdentity);

    /// <summary>
    /// Opens a sealed message using only raw Web Crypto calls and the constants written in the design doc, so a
    /// change to the format or to a suite's algorithms fails here even if sealing and opening still agree.
    /// </summary>
    private async Task SpecConformance()
    {
        await EnsureIdentitiesAsync();
        ISubtleCrypto subtle = crypto.Subtle;
        bool p256 = suite == CipherSuite.P256;
        int publicKeyLength = p256 ? 65 : 32;
        IKeyDeriveAlgorithm Agreement(CryptoKey publicKey) => p256 ? new EcdhKeyDeriveParams(publicKey) : EcdhKeyDeriveParams.X25519(publicKey);
        IKeyImportAlgorithm agreementImport = p256 ? EcKeyImportParams.Ecdh(NamedCurve.P256) : NamedAlgorithm.X25519;
        IKeyImportAlgorithm signingImport = p256 ? EcKeyImportParams.Ecdsa(NamedCurve.P256) : NamedAlgorithm.Ed25519;
        ISignAlgorithm signing = p256 ? new EcdsaParams(DigestAlgorithm.Sha256) : NamedAlgorithm.Ed25519;

        SealedMessage sealedMessage = await SealAsync("spec check", Alice, Bob);
        byte[] data = sealedMessage.Data.ToArray();

        // 6.1: header = version || suite || flags || ephemeral public key.
        int headerLength = 3 + publicKeyLength;
        byte[] header = data[..headerLength];
        Check.Equal((byte)0x01, header[0], "version");
        Check.Equal(p256 ? (byte)0x02 : (byte)0x01, header[1], "suite");
        Check.Equal((byte)0x00, header[2], "flags");
        byte[] ephemeralPublic = header[3..];

        // 6.2: shared secret, then HKDF-SHA-256 to a 32-byte key and a 12-byte IV.
        byte[] recipientAgreement = Bob.PublicIdentity.AgreementKey.ToArray();
        using CryptoKey ephemeral = await subtle.ImportKeyAsync(KeyFormat.Raw, ephemeralPublic, agreementImport, true, KeyUsages.None);
        byte[] shared = await subtle.DeriveBitsAsync(Agreement(ephemeral), Bob.AgreementKey, 256);
        using CryptoKey ikm = await subtle.ImportKeyAsync(KeyFormat.Raw, shared, NamedAlgorithm.Hkdf, false, KeyUsages.DeriveBits);
        byte[] info = [.. "BlazorCrypto.Messaging/v1/seal"u8, header[1]];
        byte[] okm = await subtle.DeriveBitsAsync(new HkdfParams(DigestAlgorithm.Sha256, (byte[])[.. ephemeralPublic, .. recipientAgreement], info), ikm, 44 * 8);
        using CryptoKey aes = await subtle.ImportKeyAsync(KeyFormat.Raw, okm.AsMemory(0, 32), NamedAlgorithm.AesGcm, false, KeyUsages.Decrypt);
        byte[] inner = await subtle.DecryptAsync(new AesGcmParams(okm.AsMemory(32, 12)) { AdditionalData = header }, aes, data.AsMemory(headerLength));

        // 6.3: inner = message id || sent at || sender fingerprint || signature || body.
        byte[] messageId = inner[..16];
        byte[] sentAt = inner[16..24];
        byte[] senderFingerprint = inner[24..56];
        byte[] signature = inner[56..120];
        int contentLength = (inner[120] << 24) | (inner[121] << 16) | (inner[122] << 8) | inner[123];
        int bodyLength = 4 + contentLength + 2;
        byte[] body = inner[120..(120 + bodyLength)];
        Check.Equal(inner.Length, 120 + bodyLength, "inner length without padding");
        Check.Equal(0, (inner[^2] << 8) | inner[^1], "attachment count");
        Check.True(senderFingerprint.AsSpan().SequenceEqual(Alice.PublicIdentity.Fingerprint.Span), "sender fingerprint");
        Check.Equal(sealedMessage.MessageId, new Guid(messageId, bigEndian: true), "message ID");
        string json = Encoding.UTF8.GetString(body, 4, contentLength);
        Check.True(json.Contains("spec check", StringComparison.Ordinal), $"content: {json}");

        // Fingerprint = SHA-256("BlazorCrypto.Messaging/v1/fingerprint" || public identity bytes).
        byte[] expectedFingerprint = SHA256.HashData([.. "BlazorCrypto.Messaging/v1/fingerprint"u8, .. Alice.PublicIdentity.ToBytes()]);
        Check.True(expectedFingerprint.AsSpan().SequenceEqual(senderFingerprint), "fingerprint formula");

        // 6.4: the signature covers the label, header, both fingerprints, message id, sent at and SHA-256(body).
        byte[] signed =
        [
            .. "BlazorCrypto.Messaging/v1/sign"u8, .. header, .. Bob.PublicIdentity.Fingerprint.Span, .. senderFingerprint,
            .. messageId, .. sentAt, .. SHA256.HashData(body),
        ];
        using CryptoKey verifyKey = await subtle.ImportKeyAsync(KeyFormat.Raw, Alice.PublicIdentity.SigningKey, signingImport, true, KeyUsages.Verify);
        Check.True(await subtle.VerifyAsync(signing, verifyKey, signature, signed), "signature over the spec's signed data");
    }

    private async Task Support()
    {
        Check.True(await suite.IsSupportedAsync(crypto.Subtle), $"{suite} should be supported in Chromium.");
    }

    private async Task CreateIdentity()
    {
        using PrivateIdentity identity = await messenger.CreateIdentityAsync(suite, extractable: true);
        PublicIdentity pub = identity.PublicIdentity;
        Check.Equal(suite, identity.Suite);
        Check.True(identity.Extractable, "Extractable");
        Check.Equal(suite.SigningKeyLength, pub.SigningKey.Length, "signing key length");
        Check.Equal(suite.AgreementKeyLength, pub.AgreementKey.Length, "agreement key length");
        if (suite == CipherSuite.P256)
        {
            Check.True(pub.SigningKey.Span[0] == 0x04 && pub.AgreementKey.Span[0] == 0x04, "P-256 keys are uncompressed points.");
        }
        Check.Equal(pub, PublicIdentity.Parse(pub.ToString()));

        // The managed SHA-256 used for fingerprints in WebAssembly matches the browser's.
        byte[] expected = await crypto.Subtle.DigestAsync(DigestAlgorithm.Sha256, (byte[])[.. MessageFormat.FingerprintLabel, .. pub.ToBytes()]);
        Check.Bytes(expected, pub.Fingerprint, "fingerprint");

        using PrivateIdentity other = await messenger.CreateIdentityAsync(suite, extractable: false);
        Check.True(!other.Extractable, "not Extractable");
        Check.True(pub != other.PublicIdentity && !pub.Equals(other.PublicIdentity), "Two new identities should differ.");
        Check.Equal(SafetyNumber.Compute(pub, other.PublicIdentity), SafetyNumber.Compute(other.PublicIdentity, pub));
    }

    private async Task RoundTrip()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("Hello, Bob! ✉", Alice, Bob);
        int contentLength = Encoding.UTF8.GetByteCount("{\"Text\":\"Hello, Bob! \\u2709\"}");
        Check.Equal(contentLength + Overhead(suite), sealedMessage.Data.Length, "sealed length (content + overhead)");
        Check.Equal(suite, sealedMessage.Suite);
        Check.Bytes(sealedMessage.Data, Convert.FromBase64String(ToBase64(sealedMessage.ToBase64Url())), "base64url");

        OpenedMessage<ChatMessage> opened = await OpenAsync(sealedMessage.Data, Bob, Alice);
        Check.Equal("Hello, Bob! ✉", opened.Message.Text);
        Check.Equal(Alice.PublicIdentity, opened.Sender);
        Check.Equal(sealedMessage.MessageId, opened.MessageId);
        Check.Equal(Now, opened.SentAt);

        // Bob replies with the JsonTypeInfo overload and a resolver.
        SealedMessage reply = await SealAsync("Hi Alice", Bob, Alice);
        OpenedMessage<ChatMessage> openedReply = await messenger.OpenAsync(reply.Data, MessagingJson.Default.ChatMessage, Alice, new Contacts(Bob.PublicIdentity));
        Check.Equal("Hi Alice", openedReply.Message.Text);

        // The JsonTypeInfo overload with an expected sender.
        openedReply = await messenger.OpenAsync(reply.Data, MessagingJson.Default.ChatMessage, Alice, Bob.PublicIdentity);
        Check.Equal("Hi Alice", openedReply.Message.Text);
        await Check.ThrowsAsync<UnknownSenderException>(() => messenger.OpenAsync(reply.Data, MessagingJson.Default.ChatMessage, Alice, Alice.PublicIdentity));
    }

    private async Task Resolver()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("via resolver", Alice, Bob);
        var serializer = new JsonMessageSerializer<ChatMessage>(MessagingJson.Default.ChatMessage);

        var opened = await messenger.OpenAsync(sealedMessage.Data, serializer, Bob, new Contacts(Carol.PublicIdentity, Alice.PublicIdentity));
        Check.Equal("via resolver", opened.Message.Text);
        Check.Equal(Alice.PublicIdentity, opened.Sender);

        await Check.ThrowsAsync<UnknownSenderException>(() => messenger.OpenAsync(sealedMessage.Data, serializer, Bob, new Contacts(Carol.PublicIdentity)));
        await Check.ThrowsAsync<UnknownSenderException>(() => OpenAsync(sealedMessage.Data, Bob, Carol));

        // A resolver that answers with the wrong identity is not trusted.
        await Check.ThrowsAsync<UnknownSenderException>(() => messenger.OpenAsync(sealedMessage.Data, serializer, Bob, new LyingResolver(Carol.PublicIdentity)));
    }

    private async Task Fresh()
    {
        await EnsureIdentitiesAsync();
        SealedMessage first = await SealAsync("same", Alice, Bob);
        SealedMessage second = await SealAsync("same", Alice, Bob);
        Check.True(first.MessageId != second.MessageId, "Message IDs should differ.");
        int header = MessageFormat.HeaderLength(suite);
        Check.True(!first.Data.Span[3..header].SequenceEqual(second.Data.Span[3..header]), "Ephemeral keys should differ.");
        Check.True(!first.Data.Span[header..].SequenceEqual(second.Data.Span[header..]), "Ciphertexts should differ.");
    }

    private async Task WrongRecipient()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("for Bob only", Alice, Bob);
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(sealedMessage.Data, Carol, Alice));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(sealedMessage.Data, Alice, Alice));
    }

    private async Task Tampering()
    {
        await EnsureIdentitiesAsync();
        byte[] data = (await SealAsync("tamper", Alice, Bob)).Data.ToArray();
        for (int i = 0; i < data.Length; i++)
        {
            byte[] changed = (byte[])data.Clone();
            changed[i] ^= 0x01;
            Exception ex = await Check.ThrowsAsync<SecureMessagingException>(() => OpenAsync(changed, Bob, Alice));
            Type expected = i switch
            {
                0 => typeof(MessageFormatException),          // version
                1 => typeof(UnsupportedSuiteException),       // suite 0x01 -> 0x00, 0x02 -> 0x03
                2 => typeof(MessageFormatException),          // flags
                _ => typeof(MessageAuthenticationException),  // ephemeral key, ciphertext, tag
            };

            // A changed P-256 ephemeral key is usually not a point on the curve, which is caught when importing it.
            bool invalidPoint = suite == CipherSuite.P256 && i < MessageFormat.HeaderLength(suite) && ex is MessageFormatException;
            Check.True(ex.GetType() == expected || invalidPoint, $"exception for byte {i}: expected {expected.Name} but was {ex.GetType().Name}");
        }

        // The other suite's ID is known but does not match the recipient. If its messages are longer, the
        // relabelled message is first too short for it; padded to length, it fails on the suite.
        CipherSuite other = suite == CipherSuite.X25519Ed25519 ? CipherSuite.P256 : CipherSuite.X25519Ed25519;
        byte[] otherSuite = (byte[])data.Clone();
        otherSuite[1] = other.Id;
        if (otherSuite.Length < MessageFormat.MinMessageLength(other))
        {
            await Check.ThrowsAsync<MessageFormatException>(() => OpenAsync(otherSuite, Bob, Alice));
            otherSuite = [.. otherSuite, .. new byte[MessageFormat.MinMessageLength(other)]];
        }

        await Check.ThrowsAsync<UnsupportedSuiteException>(() => OpenAsync(otherSuite, Bob, Alice));
    }

    private async Task Truncation()
    {
        await EnsureIdentitiesAsync();
        byte[] data = (await SealAsync("truncate me", Alice, Bob)).Data.ToArray();
        for (int length = 0; length < data.Length; length++)
        {
            Exception ex = await Check.ThrowsAsync<SecureMessagingException>(() => OpenAsync(data.AsMemory(0, length), Bob, Alice));
            Type expected = length < Overhead(suite) ? typeof(MessageFormatException) : typeof(MessageAuthenticationException);
            Check.Equal(expected, ex.GetType(), $"exception for length {length}");
        }

        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync((byte[])[.. data, 0], Bob, Alice));
    }

    private async Task ReSealToThirdParty()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("Bob, keep this to yourself", Alice, Bob);

        // Bob decrypts the inner plaintext, signed by Alice, and seals it again for Carol.
        (_, byte[] inner) = await messenger.DecryptAsync(sealedMessage.Data, Bob);
        using SecureMessenger.Envelope envelope = await messenger.CreateEnvelopeAsync(Carol.PublicIdentity);
        byte[] forwarded = await messenger.EncryptAsync(envelope, inner);

        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(forwarded, Carol, Alice));
    }

    private async Task Padding()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("padding", Alice, Bob);
        (_, byte[] inner) = await messenger.DecryptAsync(sealedMessage.Data, Bob);

        using (SecureMessenger.Envelope envelope = await messenger.CreateEnvelopeAsync(Bob.PublicIdentity))
        {
            byte[] nonZero = await messenger.EncryptAsync(envelope, (byte[])[.. inner, 0, 1]);
            await Check.ThrowsAsync<MessageFormatException>(() => OpenAsync(nonZero, Bob, Alice));
        }

        using (SecureMessenger.Envelope envelope = await messenger.CreateEnvelopeAsync(Bob.PublicIdentity))
        {
            // Zero padding parses, but the new header (ephemeral key) is not the one Alice signed.
            byte[] zero = await messenger.EncryptAsync(envelope, (byte[])[.. inner, 0, 0]);
            await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(zero, Bob, Alice));
        }
    }

    private async Task Padme()
    {
        await EnsureIdentitiesAsync();
        string text = new('x', 1000);
        SealedMessage sealedMessage = await SealAsync(text, Alice, Bob, new SealOptions { Padding = MessagePadding.Padme });
        int contentLength = Encoding.UTF8.GetByteCount($"{{\"Text\":\"{text}\"}}");
        int unpadded = MessageFormat.InnerFixedLength(suite) + 6 + contentLength;
        long innerLength = MessageFormat.PadmeLength(unpadded);
        Check.True(innerLength > unpadded, "This length should get padding.");
        Check.Equal(MessageFormat.HeaderLength(suite) + innerLength + 16, (long)sealedMessage.Data.Length, "padded sealed length");
        Check.Equal(text, (await OpenAsync(sealedMessage.Data, Bob, Alice)).Message.Text);
    }

    private async Task SizeCap()
    {
        await EnsureIdentitiesAsync();
        int max = Overhead(suite) + 123;
        SecureMessenger small = Create(crypto, maxMessageSize: max);
        SealedMessage fits = await small.SealAsync(new ChatMessage(new string('a', 100)), MessagingJson.Default.ChatMessage, Alice, Bob.PublicIdentity);
        Check.True(fits.Data.Length <= max, "The message should fit.");
        await Check.ThrowsAsync<MessageFormatException>(() =>
            small.SealAsync(new ChatMessage(new string('a', 200)), MessagingJson.Default.ChatMessage, Alice, Bob.PublicIdentity));

        SealedMessage large = await SealAsync(new string('a', 200), Alice, Bob);
        await Check.ThrowsAsync<MessageFormatException>(() =>
            small.OpenAsync(large.Data, MessagingJson.Default.ChatMessage, Bob, new Contacts(Alice.PublicIdentity)));
    }

    private async Task Suites()
    {
        await EnsureIdentitiesAsync();
        CipherSuite otherSuite = suite == CipherSuite.X25519Ed25519 ? CipherSuite.P256 : CipherSuite.X25519Ed25519;
        using PrivateIdentity other = await messenger.CreateIdentityAsync(otherSuite, extractable: false);

        // Sealing needs both identities in one suite; opening needs the message in the recipient's suite.
        await Check.ThrowsAsync<UnsupportedSuiteException>(() =>
            messenger.SealAsync(new ChatMessage("x"), MessagingJson.Default.ChatMessage, Alice, other.PublicIdentity));
        await Check.ThrowsAsync<UnsupportedSuiteException>(() =>
            messenger.SealAsync(new ChatMessage("x"), MessagingJson.Default.ChatMessage, other, Bob.PublicIdentity));
        SealedMessage sealedMessage = await SealAsync("x", Alice, Bob);
        await Check.ThrowsAsync<UnsupportedSuiteException>(() => OpenAsync(sealedMessage.Data, other, Alice));
        Check.True(SafetyNumberThrows(other.PublicIdentity, Alice.PublicIdentity), "Safety numbers need one suite.");

        static bool SafetyNumberThrows(PublicIdentity a, PublicIdentity b)
        {
            try
            {
                SafetyNumber.Compute(a, b);
                return false;
            }
            catch (UnsupportedSuiteException)
            {
                return true;
            }
        }
    }

    private async Task Attachments()
    {
        await EnsureIdentitiesAsync();
        byte[] photo = new byte[1024 * 1024];
        RandomNumberGenerator.Fill(photo);
        var message = new Photo("cat.jpg", photo);

        SealedMessage sealedMessage = await messenger.SealAsync(message, new PhotoSerializer(), Alice, Bob.PublicIdentity);
        Check.Equal(Overhead(suite) + Encoding.UTF8.GetByteCount("cat.jpg") + 4 + photo.Length, sealedMessage.Data.Length, "sealed length");

        OpenedMessage<Photo> opened = await messenger.OpenAsync(sealedMessage.Data, new PhotoSerializer(), Bob, Alice.PublicIdentity);
        Check.Equal("cat.jpg", opened.Message.Name);
        Check.True(opened.Message.Data.Span.SequenceEqual(photo), "The attachment bytes should round trip.");
    }

    private async Task JsonAttachment()
    {
        await EnsureIdentitiesAsync();
        byte[] photo = new byte[100_000];
        RandomNumberGenerator.Fill(photo);
        var message = new PhotoChat("look", new Attachment(photo, "image/jpeg", "cat.jpg"));

        SealedMessage sealedMessage = await messenger.SealAsync(message, MessagingJson.Default.PhotoChat, Alice, Bob.PublicIdentity);
        int contentLength = ContentLength(message);
        Check.Equal(Overhead(suite) + contentLength + 4 + photo.Length, sealedMessage.Data.Length, "sealed length (no base64)");

        OpenedMessage<PhotoChat> opened = await messenger.OpenAsync(sealedMessage.Data, MessagingJson.Default.PhotoChat, Bob, new Contacts(Alice.PublicIdentity));
        Check.Equal("look", opened.Message.Text);
        Check.Equal("image/jpeg", opened.Message.Photo!.MediaType);
        Check.Equal("cat.jpg", opened.Message.Photo.FileName);
        Check.True(opened.Message.Photo.Data.Span.SequenceEqual(photo), "The photo bytes should round trip.");

        SealedMessage none = await messenger.SealAsync(new PhotoChat("no photo", null), MessagingJson.Default.PhotoChat, Alice, Bob.PublicIdentity);
        Check.Equal(null, (await messenger.OpenAsync(none.Data, MessagingJson.Default.PhotoChat, Bob, new Contacts(Alice.PublicIdentity))).Message.Photo);
    }

    private async Task MaximumSize()
    {
        await EnsureIdentitiesAsync();
        const int max = SecureMessagingOptions.DefaultMaxMessageSize;
        int contentLength = ContentLength(new PhotoChat("big", new Attachment(Array.Empty<byte>(), "image/jpeg", "big.jpg")));
        byte[] photo = new byte[max - Overhead(suite) - contentLength - 4];
        RandomNumberGenerator.Fill(photo);
        byte[] photoHash = SHA256.HashData(photo);

        SealedMessage sealedMessage = await messenger.SealAsync(new PhotoChat("big", new Attachment(photo, "image/jpeg", "big.jpg")), MessagingJson.Default.PhotoChat, Alice, Bob.PublicIdentity);
        Check.Equal(max, sealedMessage.Data.Length, "sealed length");

        OpenedMessage<PhotoChat> opened = await messenger.OpenAsync(sealedMessage.Data, MessagingJson.Default.PhotoChat, Bob, new Contacts(Alice.PublicIdentity));
        Check.Bytes(photoHash, SHA256.HashData(opened.Message.Photo!.Data.Span), "SHA-256 of the 20 MiB photo");

        byte[] tooLarge = new byte[photo.Length + 1];
        await Check.ThrowsAsync<MessageFormatException>(() =>
            messenger.SealAsync(new PhotoChat("big", new Attachment(tooLarge, "image/jpeg", "big.jpg")), MessagingJson.Default.PhotoChat, Alice, Bob.PublicIdentity));
        await Check.ThrowsAsync<MessageFormatException>(() =>
            messenger.OpenAsync((byte[])[.. sealedMessage.Data.Span, 0], MessagingJson.Default.PhotoChat, Bob, new Contacts(Alice.PublicIdentity)));
    }

    /// <summary>The serialized content length of a message; attachment references don't depend on the bytes' length.</summary>
    private static int ContentLength(PhotoChat message)
    {
        var output = new ArrayBufferWriter<byte>();
        new JsonMessageSerializer<PhotoChat>(MessagingJson.Default.PhotoChat).Serialize(message, output, new AttachmentCollection());
        return output.WrittenCount;
    }

    private async Task Disposed()
    {
        await EnsureIdentitiesAsync();
        PrivateIdentity temporary = await messenger.CreateIdentityAsync(suite, extractable: false);
        SealedMessage sealedMessage = await SealAsync("before dispose", Alice, temporary);
        temporary.Dispose();
        temporary.Dispose();
        await Check.ThrowsAsync<ObjectDisposedException>(() => OpenAsync(sealedMessage.Data, temporary, Alice));
        await Check.ThrowsAsync<ObjectDisposedException>(() => SealAsync("after dispose", temporary, Bob));
    }

    private static string ToBase64(string base64Url)
    {
        string text = base64Url.Replace('-', '+').Replace('_', '/');
        return text.PadRight(text.Length + ((4 - (text.Length % 4)) % 4), '=');
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class Contacts(params PublicIdentity[] identities) : ISenderResolver
    {
        public ValueTask<PublicIdentity?> ResolveAsync(ReadOnlyMemory<byte> fingerprint) =>
            ValueTask.FromResult(identities.FirstOrDefault(i => i.Fingerprint.Span.SequenceEqual(fingerprint.Span)));
    }

    private sealed class LyingResolver(PublicIdentity identity) : ISenderResolver
    {
        public ValueTask<PublicIdentity?> ResolveAsync(ReadOnlyMemory<byte> fingerprint) => ValueTask.FromResult<PublicIdentity?>(identity);
    }

    private sealed record Photo(string Name, ReadOnlyMemory<byte> Data);

    /// <summary>A custom serializer that keeps the bytes in the attachment section.</summary>
    private sealed class PhotoSerializer : IMessageSerializer<Photo>
    {
        public void Serialize(Photo value, IBufferWriter<byte> output, AttachmentCollection attachments)
        {
            output.Write(Encoding.UTF8.GetBytes(value.Name));
            attachments.Add(value.Data);
        }

        public Photo Deserialize(ReadOnlySpan<byte> content, AttachmentCollection attachments) =>
            new(Encoding.UTF8.GetString(content), attachments[0]);
    }
}
