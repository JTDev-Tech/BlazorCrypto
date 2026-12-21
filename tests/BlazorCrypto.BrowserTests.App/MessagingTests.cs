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
    /// <summary>Envelope for one recipient + fixed inner fields + body framing + tag: 271 bytes for suite 1, 304 for P-256.</summary>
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
        yield return ("spec: a message to two recipients opens step by step with raw Web Crypto (design section 6)", SpecConformance);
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
        yield return ("multi-recipient: each recipient opens and sees the signed recipient list", MultiRecipient);
        yield return ("multi-recipient: IncludeSender lets the sender open their own message", IncludeSender);
        yield return ("multi-recipient: swapping, relabelling or miscounting stanzas is rejected", RecipientTampering);
        yield return ("multi-recipient: 64 recipients seal and open; bad recipient lists throw", RecipientLimits);
        yield return ("remove: by position, the others still open it and the removed one can't", RemoveByPosition);
        yield return ("remove: by fingerprint, with an identity that can open the message", RemoveByFingerprint);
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

        SealedMessage sealedMessage = await messenger.SealAsync(
            new ChatMessage("spec check"), MessagingJson.Default.ChatMessage, Alice, [Bob.PublicIdentity, Carol.PublicIdentity]);
        byte[] data = sealedMessage.Data.ToArray();

        // 6.1: header = version || suite || flags || recipient count || ephemeral public key, then the presence
        // mask (one bit per recipient), one 48-byte stanza per present recipient and the 12-byte content IV.
        int headerLength = 4 + publicKeyLength;
        byte[] header = data[..headerLength];
        Check.Equal((byte)0x01, header[0], "version");
        Check.Equal(p256 ? (byte)0x02 : (byte)0x01, header[1], "suite");
        Check.Equal((byte)0x00, header[2], "flags");
        Check.Equal((byte)2, header[3], "recipient count");
        byte[] ephemeralPublic = header[4..];
        Check.Equal((byte)0x03, data[headerLength], "presence mask");
        int stanzas = headerLength + 1;
        int envelopeLength = stanzas + (2 * 48) + 12;
        byte[] contentIv = data[(envelopeLength - 12)..envelopeLength];

        // 6.2: Carol's shared secret, then HKDF-SHA-256 to her 32-byte key-wrapping key and 12-byte IV.
        byte[] carolAgreement = Carol.PublicIdentity.AgreementKey.ToArray();
        using CryptoKey ephemeral = await subtle.ImportKeyAsync(KeyFormat.Raw, ephemeralPublic, agreementImport, true, KeyUsages.None);
        byte[] shared = await subtle.DeriveBitsAsync(Agreement(ephemeral), Carol.AgreementKey, 256);
        using CryptoKey ikm = await subtle.ImportKeyAsync(KeyFormat.Raw, shared, NamedAlgorithm.Hkdf, false, KeyUsages.DeriveBits);
        byte[] info = [.. "BlazorCrypto.Messaging/v1/seal"u8, header[1]];
        byte[] okm = await subtle.DeriveBitsAsync(new HkdfParams(DigestAlgorithm.Sha256, (byte[])[.. ephemeralPublic, .. carolAgreement], info), ikm, 44 * 8);
        using CryptoKey kek = await subtle.ImportKeyAsync(KeyFormat.Raw, okm.AsMemory(0, 32), NamedAlgorithm.AesGcm, false, KeyUsages.Decrypt);

        // Stanzas are in the sender's order and carry no names: Carol's is the second; the first is Bob's.
        var stanzaParams = new AesGcmParams(okm.AsMemory(32, 12)) { AdditionalData = header };
        await Check.WebCryptoErrorAsync("OperationError", () => subtle.DecryptAsync(stanzaParams, kek, data.AsMemory(stanzas, 48)));
        byte[] contentKey = await subtle.DecryptAsync(stanzaParams, kek, data.AsMemory(stanzas + 48, 48));
        Check.Equal(32, contentKey.Length, "content key length");
        using CryptoKey aes = await subtle.ImportKeyAsync(KeyFormat.Raw, contentKey, NamedAlgorithm.AesGcm, false, KeyUsages.Decrypt);
        byte[] inner = await subtle.DecryptAsync(new AesGcmParams(contentIv) { AdditionalData = (byte[])[.. header, .. contentIv] }, aes, data.AsMemory(envelopeLength));

        // 6.3: inner = message id || sent at || sender fingerprint || signature || recipient fingerprints || body.
        byte[] messageId = inner[..16];
        byte[] sentAt = inner[16..24];
        byte[] senderFingerprint = inner[24..56];
        byte[] signature = inner[56..120];
        byte[] recipientFingerprints = inner[120..184];
        Check.True(recipientFingerprints.AsSpan().SequenceEqual([.. Bob.PublicIdentity.Fingerprint.Span, .. Carol.PublicIdentity.Fingerprint.Span]), "recipient fingerprints");
        int contentLength = (inner[184] << 24) | (inner[185] << 16) | (inner[186] << 8) | inner[187];
        int bodyLength = 4 + contentLength + 2;
        byte[] body = inner[184..(184 + bodyLength)];
        Check.Equal(inner.Length, 184 + bodyLength, "inner length without padding");
        Check.Equal(0, (inner[^2] << 8) | inner[^1], "attachment count");
        Check.True(senderFingerprint.AsSpan().SequenceEqual(Alice.PublicIdentity.Fingerprint.Span), "sender fingerprint");
        Check.Equal(sealedMessage.MessageId, new Guid(messageId, bigEndian: true), "message ID");
        string json = Encoding.UTF8.GetString(body, 4, contentLength);
        Check.True(json.Contains("spec check", StringComparison.Ordinal), $"content: {json}");

        // Fingerprint = SHA-256("BlazorCrypto.Messaging/v1/fingerprint" || public identity bytes).
        byte[] expectedFingerprint = SHA256.HashData([.. "BlazorCrypto.Messaging/v1/fingerprint"u8, .. Alice.PublicIdentity.ToBytes()]);
        Check.True(expectedFingerprint.AsSpan().SequenceEqual(senderFingerprint), "fingerprint formula");

        // 6.4: the signature covers the label, the header, the content IV, the recipient and sender fingerprints,
        // message id, sent at and SHA-256(body); not the mask or the stanzas, so a recipient can be removed.
        byte[] signed =
        [
            .. "BlazorCrypto.Messaging/v1/sign"u8, .. header, .. contentIv, .. recipientFingerprints, .. senderFingerprint,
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
        Check.True(!first.Data.Span[MessageFormat.HeaderPrefixLength..header].SequenceEqual(second.Data.Span[MessageFormat.HeaderPrefixLength..header]), "Ephemeral keys should differ.");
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
                3 => typeof(MessageFormatException),          // recipient count: 1 -> 0 is invalid
                _ when i == MessageFormat.HeaderLength(suite) => typeof(MessageFormatException), // mask: no recipient left
                _ => typeof(MessageAuthenticationException),  // ephemeral key, stanza, IV, ciphertext, tag
            };

            // A changed P-256 ephemeral key is usually not a point on the curve, which is caught when importing it.
            bool invalidPoint = suite == CipherSuite.P256 && i < MessageFormat.HeaderLength(suite) && ex is MessageFormatException;
            Check.True(ex.GetType() == expected || invalidPoint, $"exception for byte {i}: expected {expected.Name} but was {ex.GetType().Name}");
        }

        // The other suite's ID is known but does not match the recipient. If its messages are longer, the
        // relabelled message is first too short for it; padded to length, and with a valid presence mask where the
        // other suite's header ends, it fails on the suite.
        CipherSuite other = suite == CipherSuite.X25519Ed25519 ? CipherSuite.P256 : CipherSuite.X25519Ed25519;
        byte[] otherSuite = (byte[])data.Clone();
        otherSuite[1] = other.Id;
        if (otherSuite.Length < MessageFormat.MinMessageLength(other))
        {
            await Check.ThrowsAsync<MessageFormatException>(() => OpenAsync(otherSuite, Bob, Alice));
            otherSuite = [.. otherSuite, .. new byte[MessageFormat.MinMessageLength(other)]];
        }

        otherSuite[MessageFormat.HeaderLength(other)] = 0x01;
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
        byte[] inner = (await messenger.DecryptAsync(sealedMessage.Data, Bob)).Inner;
        byte[] forwarded = await messenger.EncryptInnerAsync(suite, [Carol.PublicIdentity], inner);

        // Carol is not in the recipient list Alice signed, so she must reject it.
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(forwarded, Carol, Alice));
    }

    private async Task Padding()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("padding", Alice, Bob);
        byte[] inner = (await messenger.DecryptAsync(sealedMessage.Data, Bob)).Inner;

        byte[] nonZero = await messenger.EncryptInnerAsync(suite, [Bob.PublicIdentity], (byte[])[.. inner, 0, 1]);
        await Check.ThrowsAsync<MessageFormatException>(() => OpenAsync(nonZero, Bob, Alice));

        // Zero padding parses, but the new header (ephemeral key) and IV are not the ones Alice signed.
        byte[] zero = await messenger.EncryptInnerAsync(suite, [Bob.PublicIdentity], (byte[])[.. inner, 0, 0]);
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(zero, Bob, Alice));
    }

    private async Task Padme()
    {
        await EnsureIdentitiesAsync();
        string text = new('x', 1000);
        SealedMessage sealedMessage = await SealAsync(text, Alice, Bob, new SealOptions { Padding = MessagePadding.Padme });
        int contentLength = Encoding.UTF8.GetByteCount($"{{\"Text\":\"{text}\"}}");
        int unpadded = MessageFormat.InnerFixedLength(suite, 1) + 6 + contentLength;
        long innerLength = MessageFormat.PadmeLength(unpadded);
        Check.True(innerLength > unpadded, "This length should get padding.");
        Check.Equal(MessageFormat.EnvelopeLength(suite, 1) + innerLength + 16, (long)sealedMessage.Data.Length, "padded sealed length");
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

    private Task<SealedMessage> SealToAsync(string text, PrivateIdentity from, IReadOnlyList<PublicIdentity> to, SealOptions? options = null) =>
        messenger.SealAsync(new ChatMessage(text), MessagingJson.Default.ChatMessage, from, to, options);

    private static bool SameFingerprints(IReadOnlyList<ReadOnlyMemory<byte>> actual, params PrivateIdentity[] expected) =>
        actual.Count == expected.Length && actual.Zip(expected).All(p => p.First.Span.SequenceEqual(p.Second.PublicIdentity.Fingerprint.Span));

    private async Task MultiRecipient()
    {
        await EnsureIdentitiesAsync();
        SealedMessage single = await SealAsync("to both", Alice, Bob);
        SealedMessage both = await SealToAsync("to both", Alice, [Bob.PublicIdentity, Carol.PublicIdentity]);
        Check.Equal(single.Data.Length + 80, both.Data.Length, "each extra recipient adds 80 bytes");
        Check.Equal((byte)2, both.Data.Span[3], "recipient count");

        foreach (PrivateIdentity recipient in new[] { Bob, Carol })
        {
            OpenedMessage<ChatMessage> opened = await OpenAsync(both.Data, recipient, Alice);
            Check.Equal("to both", opened.Message.Text);
            Check.Equal(both.MessageId, opened.MessageId, "message ID");
            Check.True(SameFingerprints(opened.RecipientFingerprints, Bob, Carol), "recipient list in the sender's order");
        }

        // A single-recipient message lists just that recipient; Alice is not on either list.
        Check.True(SameFingerprints((await OpenAsync(single.Data, Bob, Alice)).RecipientFingerprints, Bob), "single recipient list");
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(both.Data, Alice, Alice));
    }

    private async Task IncludeSender()
    {
        await EnsureIdentitiesAsync();
        var options = new SealOptions { IncludeSender = true };
        SealedMessage sealedMessage = await SealAsync("my copy", Alice, Bob, options);
        Check.Equal((byte)2, sealedMessage.Data.Span[3], "recipient count");

        // The sender is appended after the recipients, and can open the message on any device with their identity.
        OpenedMessage<ChatMessage> own = await OpenAsync(sealedMessage.Data, Alice, Alice);
        Check.Equal("my copy", own.Message.Text);
        Check.True(SameFingerprints(own.RecipientFingerprints, Bob, Alice), "sender appended");
        Check.True(SameFingerprints((await OpenAsync(sealedMessage.Data, Bob, Alice)).RecipientFingerprints, Bob, Alice), "Bob sees the same list");

        // Listing the sender explicitly as well does not add a second copy for them.
        SealedMessage listed = await SealToAsync("my copy", Alice, [Alice.PublicIdentity, Bob.PublicIdentity], options);
        Check.Equal((byte)2, listed.Data.Span[3], "no duplicate for the sender");
        Check.True(SameFingerprints((await OpenAsync(listed.Data, Bob, Alice)).RecipientFingerprints, Alice, Bob), "explicit order kept");

        // Without IncludeSender the sender cannot open their own message.
        SealedMessage notIncluded = await SealAsync("not mine", Alice, Bob);
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(notIncluded.Data, Alice, Alice));
    }

    private async Task RecipientTampering()
    {
        await EnsureIdentitiesAsync();
        byte[] data = (await SealToAsync("bob and carol", Alice, [Bob.PublicIdentity, Carol.PublicIdentity])).Data.ToArray();
        int mask = MessageFormat.HeaderLength(suite);
        int first = mask + 1;
        int stanza = MessageFormat.StanzaLength;
        byte[] bobStanza = data[first..(first + stanza)];
        byte[] carolStanza = data[(first + stanza)..(first + (2 * stanza))];
        byte[] rest = data[(first + (2 * stanza))..];

        // Swapping the two stanzas: each recipient still unwraps the content key, but at the other's position in
        // the signed recipient list.
        byte[] swapped = [.. data[..first], .. carolStanza, .. bobStanza, .. rest];
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(swapped, Bob, Alice));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(swapped, Carol, Alice));

        // Relabelling Bob's stanza as the second recipient's, with Carol's removed.
        byte[] relabelled = [.. data[..first], .. bobStanza, .. rest];
        relabelled[mask] = 0x02;
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(relabelled, Bob, Alice));

        // Removing Carol's stanza and setting the count to 1 changes the header each stanza is bound to.
        byte[] recounted = [.. data[..first], .. bobStanza, .. rest];
        recounted[3] = 1;
        recounted[mask] = 0x01;
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(recounted, Bob, Alice));

        // Clearing Carol's bit but leaving her stanza, or dropping her stanza but leaving her bit: the parts no
        // longer line up.
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(With(data, mask, 0x01), Bob, Alice));
        await Check.ThrowsAsync<SecureMessagingException>(() => OpenAsync((byte[])[.. data[..first], .. bobStanza, .. rest], Bob, Alice));

        // Claiming a third recipient: too short for three, or (once long enough) the stanzas no longer line up.
        byte[] claimed = (byte[])data.Clone();
        claimed[3] = 3;
        await Check.ThrowsAsync<MessageFormatException>(() => OpenAsync(claimed, Bob, Alice));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync((byte[])[.. claimed, .. new byte[80]], Bob, Alice));

        // Overwriting Carol's stanza with a copy of Bob's has the effect of removing Carol: stanzas aren't signed,
        // so Bob still opens it, and Carol finds no stanza of hers.
        byte[] overwritten = [.. data[..first], .. bobStanza, .. bobStanza, .. rest];
        Check.Equal("bob and carol", (await OpenAsync(overwritten, Bob, Alice)).Message.Text);
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(overwritten, Carol, Alice));

        static byte[] With(byte[] source, int index, byte value)
        {
            byte[] copy = (byte[])source.Clone();
            copy[index] = value;
            return copy;
        }
    }

    private async Task RemoveByPosition()
    {
        await EnsureIdentitiesAsync();

        // Sealed to [Bob, Carol] with IncludeSender: Alice is the third recipient, at position 2.
        SealedMessage sealedMessage = await SealToAsync("for three", Alice, [Bob.PublicIdentity, Carol.PublicIdentity], new SealOptions { IncludeSender = true });
        SealedMessage withoutCarol = sealedMessage.WithoutRecipient(1);
        Check.Equal(sealedMessage.MessageId, withoutCarol.MessageId, "message ID");
        Check.Equal(sealedMessage.Data.Length - 48, withoutCarol.Data.Length, "a removed recipient's stanza is gone");
        Check.True(SealedMessage.GetRecipientPresence(withoutCarol.Data).SequenceEqual([true, false, true]), "presence");

        // The others still open it with a valid signature and see the list as sealed; Carol can't.
        foreach (PrivateIdentity remaining in new[] { Bob, Alice })
        {
            OpenedMessage<ChatMessage> opened = await OpenAsync(withoutCarol.Data, remaining, Alice);
            Check.Equal("for three", opened.Message.Text);
            Check.True(SameFingerprints(opened.RecipientFingerprints, Bob, Carol, Alice), "signed list as sealed");
        }

        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(withoutCarol.Data, Carol, Alice));

        // Removing Bob too leaves only Alice; the last recipient can't be removed, nor one already gone.
        byte[] onlyAlice = SealedMessage.RemoveRecipient(withoutCarol.Data, 0);
        Check.Equal("for three", (await OpenAsync(onlyAlice, Alice, Alice)).Message.Text);
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(onlyAlice, Bob, Alice));
        Check.Throws<ArgumentException>(() => SealedMessage.RemoveRecipient(onlyAlice, 2));
        Check.Throws<ArgumentException>(() => SealedMessage.RemoveRecipient(onlyAlice, 1));
        Check.Throws<ArgumentOutOfRangeException>(() => SealedMessage.RemoveRecipient(onlyAlice, 3));

        // Every changed byte of a message with a recipient removed is still rejected by Bob, except in Alice's
        // stanza: stanzas aren't signed, so that change only stops Alice opening it, like removing her would.
        byte[] data = withoutCarol.Data.ToArray();
        int aliceStanza = MessageFormat.HeaderLength(suite) + 1 + MessageFormat.StanzaLength;
        for (int i = 0; i < data.Length; i++)
        {
            byte[] changed = (byte[])data.Clone();
            changed[i] ^= 0x01;
            if (i >= aliceStanza && i < aliceStanza + MessageFormat.StanzaLength)
            {
                Check.Equal("for three", (await OpenAsync(changed, Bob, Alice)).Message.Text);
                await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(changed, Alice, Alice));
            }
            else
            {
                await Check.ThrowsAsync<SecureMessagingException>(() => OpenAsync(changed, Bob, Alice));
            }
        }
    }

    private async Task RemoveByFingerprint()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("hide me", Alice, Bob, new SealOptions { IncludeSender = true });

        // Bob hides the message from himself: he can open it, so he finds his own position.
        byte[] hidden = await messenger.RemoveRecipientAsync(sealedMessage.Data, Bob, Bob.PublicIdentity.Fingerprint);
        Check.True(SealedMessage.GetRecipientPresence(hidden).SequenceEqual([false, true]), "Bob removed");
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(hidden, Bob, Alice));
        Check.Equal("hide me", (await OpenAsync(hidden, Alice, Alice)).Message.Text);

        // After a key reset, Alice removes Bob's old identity from her copy without Bob's keys.
        byte[] reset = await messenger.RemoveRecipientAsync(sealedMessage.Data, Alice, Bob.PublicIdentity.Fingerprint);
        Check.Bytes(hidden, reset, "same result whoever removes Bob");

        // A fingerprint that isn't a recipient, the last recipient, an opener that can't open it, a bad fingerprint.
        await Check.ThrowsAsync<ArgumentException>(() => messenger.RemoveRecipientAsync(sealedMessage.Data, Alice, Carol.PublicIdentity.Fingerprint));
        await Check.ThrowsAsync<ArgumentException>(() => messenger.RemoveRecipientAsync(hidden, Alice, Alice.PublicIdentity.Fingerprint));
        await Check.ThrowsAsync<ArgumentException>(() => messenger.RemoveRecipientAsync(hidden, Alice, Bob.PublicIdentity.Fingerprint));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.RemoveRecipientAsync(hidden, Bob, Alice.PublicIdentity.Fingerprint));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.RemoveRecipientAsync(sealedMessage.Data, Carol, Bob.PublicIdentity.Fingerprint));
        await Check.ThrowsAsync<ArgumentException>(() => messenger.RemoveRecipientAsync(sealedMessage.Data, Alice, new byte[31]));

        // With the stanzas swapped in the stored bytes, Bob unwraps his key at Alice's position. Removing "Bob" by
        // the signed list would then delete Alice's stanza, so it is refused.
        byte[] data = sealedMessage.Data.ToArray();
        int first = MessageFormat.HeaderLength(suite) + 1;
        int stanza = MessageFormat.StanzaLength;
        byte[] swapped =
        [
            .. data[..first], .. data[(first + stanza)..(first + (2 * stanza))], .. data[first..(first + stanza)], .. data[(first + (2 * stanza))..],
        ];
        await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.RemoveRecipientAsync(swapped, Bob, Bob.PublicIdentity.Fingerprint));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.RemoveRecipientAsync(swapped, Alice, Bob.PublicIdentity.Fingerprint));
    }

    private async Task RecipientLimits()
    {
        await EnsureIdentitiesAsync();
        var many = new List<PrivateIdentity>();
        try
        {
            for (int i = 0; i < MessageFormat.MaxRecipients + 1; i++)
            {
                many.Add(await messenger.CreateIdentityAsync(suite, extractable: false));
            }

            List<PublicIdentity> sixtyFour = [.. many.Take(MessageFormat.MaxRecipients).Select(i => i.PublicIdentity)];
            SealedMessage sealedMessage = await SealToAsync("to 64", Alice, sixtyFour);
            SealedMessage single = await SealAsync("to 64", Alice, Bob);
            Check.Equal(single.Data.Length + (63 * 80) + 7, sealedMessage.Data.Length, "64-recipient length (8 mask bytes)");
            OpenedMessage<ChatMessage> last = await OpenAsync(sealedMessage.Data, many[MessageFormat.MaxRecipients - 1], Alice);
            Check.Equal("to 64", last.Message.Text);
            Check.Equal(MessageFormat.MaxRecipients, last.RecipientFingerprints.Count, "recipient count");

            await Check.ThrowsAsync<ArgumentException>(() => SealToAsync("x", Alice, [.. many.Select(i => i.PublicIdentity)]));
            await Check.ThrowsAsync<ArgumentException>(() => SealToAsync("x", Alice, sixtyFour, new SealOptions { IncludeSender = true }));
            await Check.ThrowsAsync<ArgumentException>(() => SealToAsync("x", Alice, []));
            await Check.ThrowsAsync<ArgumentException>(() => SealToAsync("x", Alice, [Bob.PublicIdentity, Bob.PublicIdentity]));
            await Check.ThrowsAsync<ArgumentException>(() => SealToAsync("x", Alice, [Bob.PublicIdentity, null!]));

            CipherSuite otherSuite = suite == CipherSuite.X25519Ed25519 ? CipherSuite.P256 : CipherSuite.X25519Ed25519;
            using PrivateIdentity other = await messenger.CreateIdentityAsync(otherSuite, extractable: false);
            await Check.ThrowsAsync<UnsupportedSuiteException>(() => SealToAsync("x", Alice, [Bob.PublicIdentity, other.PublicIdentity]));
        }
        finally
        {
            many.ForEach(i => i.Dispose());
        }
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
