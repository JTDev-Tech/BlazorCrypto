using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json.Serialization.Metadata;
using BlazorCrypto.Messaging.Internal;
using BlazorCrypto.Messaging.Serialization;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.Messaging;

/// <summary>The default <see cref="ISecureMessenger"/>. Register it with <c>services.AddSecureMessaging()</c>.</summary>
public sealed class SecureMessenger : ISecureMessenger
{
    private readonly ICrypto crypto;
    private readonly ISubtleCrypto subtle;
    private readonly SecureMessagingOptions options;

    /// <summary>Creates a messenger.</summary>
    /// <param name="crypto">The browser's <c>crypto</c>, for random values and <c>crypto.subtle</c>.</param>
    /// <param name="options">The options.</param>
    /// <exception cref="ArgumentException">The options are invalid.</exception>
    public SecureMessenger(ICrypto crypto, IOptions<SecureMessagingOptions> options)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        ArgumentNullException.ThrowIfNull(options);
        this.crypto = crypto;
        subtle = crypto.Subtle;
        this.options = options.Value;
        if (this.options.MaxMessageSize <= 0)
        {
            throw new ArgumentException($"{nameof(SecureMessagingOptions.MaxMessageSize)} must be positive.", nameof(options));
        }

        if (this.options.TimeProvider is null)
        {
            throw new ArgumentException($"{nameof(SecureMessagingOptions.TimeProvider)} must not be null.", nameof(options));
        }
    }

    /// <inheritdoc/>
    public async Task<PrivateIdentity> CreateIdentityAsync(CipherSuite suite, bool extractable)
    {
        ArgumentNullException.ThrowIfNull(suite);
        suite.EnsureImplemented();

        CryptoKeyPair? signing = null;
        CryptoKeyPair? agreement = null;
        try
        {
            signing = await subtle.GenerateKeyAsync(NamedAlgorithm.Ed25519, extractable, KeyUsages.Sign | KeyUsages.Verify).ConfigureAwait(false);
            agreement = await subtle.GenerateKeyAsync(NamedAlgorithm.X25519, extractable, KeyUsages.DeriveBits).ConfigureAwait(false);
            byte[] signingPublic = await subtle.ExportKeyAsync(KeyFormat.Raw, signing.PublicKey).ConfigureAwait(false);
            byte[] agreementPublic = await subtle.ExportKeyAsync(KeyFormat.Raw, agreement.PublicKey).ConfigureAwait(false);
            var identity = new PublicIdentity(suite, signingPublic, agreementPublic);
            signing.PublicKey.Dispose();
            agreement.PublicKey.Dispose();
            return new PrivateIdentity(identity, signing.PrivateKey, agreement.PrivateKey, extractable);
        }
        catch (WebCryptoException ex) when (ex.Name == "NotSupportedError")
        {
            signing?.Dispose();
            agreement?.Dispose();
            throw new UnsupportedSuiteException($"This browser does not support cipher suite {suite.Name}.", ex);
        }
        catch
        {
            signing?.Dispose();
            agreement?.Dispose();
            throw;
        }
    }

    /// <inheritdoc/>
    public async Task<SealedMessage> SealAsync<T>(T message, IMessageSerializer<T> serializer, PrivateIdentity sender, PublicIdentity recipient, SealOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(serializer);
        ArgumentNullException.ThrowIfNull(sender);
        ArgumentNullException.ThrowIfNull(recipient);
        CipherSuite suite = sender.Suite;
        if (!suite.Equals(recipient.Suite))
        {
            throw new UnsupportedSuiteException($"The sender uses cipher suite {suite.Name} and the recipient {recipient.Suite.Name}.");
        }

        suite.EnsureImplemented();
        MessagePadding padding = options?.Padding ?? MessagePadding.None;
        if (padding is not (MessagePadding.None or MessagePadding.Padme))
        {
            throw new ArgumentException($"Unknown padding {padding}.", nameof(options));
        }

        // Content can be at most the cap minus the fixed overhead; the writer stops the serializer at that point.
        var content = new LimitedBufferWriter(Math.Max(0, this.options.MaxMessageSize - MessageFormat.MinMessageLength(suite)));
        byte[]? inner = null;
        try
        {
            var attachments = new AttachmentCollection();
            serializer.Serialize(message, content, attachments);

            int fixedLength = MessageFormat.InnerFixedLength(suite);
            long bodyLength = MessageFormat.BodyLength(content.WrittenCount, attachments);
            long innerLength = fixedLength + bodyLength;
            if (padding == MessagePadding.Padme)
            {
                innerLength = MessageFormat.PadmeLength(innerLength);
            }

            long totalLength = MessageFormat.HeaderLength(suite) + innerLength + MessageFormat.TagLength;
            if (totalLength > this.options.MaxMessageSize)
            {
                throw new MessageFormatException($"The sealed message would be {totalLength} bytes, more than the maximum of {this.options.MaxMessageSize}.");
            }

            inner = new byte[innerLength];
            MessageFormat.WriteBody(inner.AsSpan(fixedLength, (int)bodyLength), content.WrittenSpan, attachments);

            using Envelope envelope = await CreateEnvelopeAsync(recipient).ConfigureAwait(false);

            // The module is loaded by now (CreateEnvelopeAsync called crypto.subtle), so the synchronous call works.
            Span<byte> messageId = stackalloc byte[MessageFormat.MessageIdLength];
            crypto.GetRandomValues(messageId);
            long sentAt = this.options.TimeProvider.GetUtcNow().ToUnixTimeMilliseconds();
            MessageFormat.WriteInnerFields(inner, messageId, sentAt, sender.PublicIdentity.Fingerprint.Span);
            var id = new Guid(messageId, bigEndian: true);

            byte[] bodyHash = await subtle.DigestAsync(DigestAlgorithm.Sha256, inner.AsMemory(fixedLength, (int)bodyLength)).ConfigureAwait(false);
            byte[] signedData = MessageFormat.BuildSignedData(
                envelope.Header,
                recipient.Fingerprint.Span,
                sender.PublicIdentity.Fingerprint.Span,
                inner.AsSpan(MessageFormat.MessageIdOffset, MessageFormat.MessageIdLength),
                sentAt,
                bodyHash);
            byte[] signature = await subtle.SignAsync(NamedAlgorithm.Ed25519, sender.SigningKey, signedData).ConfigureAwait(false);
            if (signature.Length != suite.SignatureLength)
            {
                throw new SecureMessagingException($"The browser returned a {signature.Length}-byte signature; suite {suite.Name} needs {suite.SignatureLength}.");
            }

            signature.CopyTo(inner, MessageFormat.SignatureOffset);
            byte[] data = await EncryptAsync(envelope, inner).ConfigureAwait(false);
            return new SealedMessage(data, id, suite);
        }
        finally
        {
            content.Clear();
            if (inner is not null)
            {
                CryptographicOperations.ZeroMemory(inner);
            }
        }
    }

    /// <inheritdoc/>
    public Task<SealedMessage> SealAsync<T>(T message, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity sender, PublicIdentity recipient, SealOptions? options = null) =>
        SealAsync(message, new JsonMessageSerializer<T>(jsonTypeInfo), sender, recipient, options);

    /// <inheritdoc/>
    public Task<OpenedMessage<T>> OpenAsync<T>(ReadOnlyMemory<byte> sealedMessage, IMessageSerializer<T> serializer, PrivateIdentity recipient, ISenderResolver senders)
    {
        ArgumentNullException.ThrowIfNull(senders);
        return OpenCoreAsync(sealedMessage, serializer, recipient, senders.ResolveAsync);
    }

    /// <inheritdoc/>
    public Task<OpenedMessage<T>> OpenAsync<T>(ReadOnlyMemory<byte> sealedMessage, IMessageSerializer<T> serializer, PrivateIdentity recipient, PublicIdentity expectedSender)
    {
        ArgumentNullException.ThrowIfNull(expectedSender);
        return OpenCoreAsync(
            sealedMessage,
            serializer,
            recipient,
            fingerprint => ValueTask.FromResult(fingerprint.Span.SequenceEqual(expectedSender.Fingerprint.Span) ? expectedSender : null));
    }

    /// <inheritdoc/>
    public Task<OpenedMessage<T>> OpenAsync<T>(ReadOnlyMemory<byte> sealedMessage, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity recipient, ISenderResolver senders) =>
        OpenAsync(sealedMessage, new JsonMessageSerializer<T>(jsonTypeInfo), recipient, senders);

    private async Task<OpenedMessage<T>> OpenCoreAsync<T>(
        ReadOnlyMemory<byte> sealedMessage,
        IMessageSerializer<T> serializer,
        PrivateIdentity recipient,
        Func<ReadOnlyMemory<byte>, ValueTask<PublicIdentity?>> resolveSender)
    {
        ArgumentNullException.ThrowIfNull(serializer);
        ArgumentNullException.ThrowIfNull(recipient);

        (byte[] header, byte[] inner) = await DecryptAsync(sealedMessage, recipient).ConfigureAwait(false);
        bool succeeded = false;
        try
        {
            CipherSuite suite = recipient.Suite;
            InnerMessage fields = MessageFormat.ParseInner(inner, suite);

            PublicIdentity sender = await resolveSender(fields.SenderFingerprint).ConfigureAwait(false)
                ?? throw new UnknownSenderException("The message's sender is not known.");
            if (!sender.Fingerprint.Span.SequenceEqual(fields.SenderFingerprint.Span))
            {
                throw new UnknownSenderException("The sender resolver returned an identity with a different fingerprint.");
            }

            if (!sender.Suite.Equals(suite))
            {
                throw new UnsupportedSuiteException($"The sender uses cipher suite {sender.Suite.Name} but the message uses {suite.Name}.");
            }

            byte[] bodyHash = await subtle.DigestAsync(DigestAlgorithm.Sha256, fields.Body).ConfigureAwait(false);
            byte[] signedData = MessageFormat.BuildSignedData(
                header,
                recipient.PublicIdentity.Fingerprint.Span,
                fields.SenderFingerprint.Span,
                fields.MessageId.Span,
                fields.SentAt,
                bodyHash);
            CryptoKey verifyKey = await sender.GetVerifyKeyAsync(subtle).ConfigureAwait(false);
            bool valid;
            try
            {
                valid = await subtle.VerifyAsync(NamedAlgorithm.Ed25519, verifyKey, fields.Signature, signedData).ConfigureAwait(false);
            }
            catch (WebCryptoException ex)
            {
                throw new MessageAuthenticationException("The message could not be authenticated.", ex);
            }

            if (!valid)
            {
                throw new MessageAuthenticationException("The message could not be authenticated.");
            }

            var attachments = new AttachmentCollection();
            foreach (ReadOnlyMemory<byte> attachment in fields.Attachments)
            {
                attachments.Add(attachment);
            }

            // Authenticated: only now does the serializer see the content. Its exceptions pass through.
            T value = serializer.Deserialize(fields.Content.Span, attachments);
            succeeded = true;
            return new OpenedMessage<T>(
                value,
                sender,
                new Guid(fields.MessageId.Span, bigEndian: true),
                DateTimeOffset.FromUnixTimeMilliseconds(fields.SentAt));
        }
        finally
        {
            // On success the message (its attachments in particular) may still point into the plaintext.
            if (!succeeded)
            {
                CryptographicOperations.ZeroMemory(inner);
            }
        }
    }

    /// <summary>Generates an ephemeral key for <paramref name="recipient"/>, builds the header and derives the message key.</summary>
    internal async Task<Envelope> CreateEnvelopeAsync(PublicIdentity recipient)
    {
        CipherSuite suite = recipient.Suite;
        suite.EnsureImplemented();
        CryptoKey recipientKey = await recipient.GetAgreementKeyAsync(subtle).ConfigureAwait(false);

        using CryptoKeyPair ephemeral = await subtle.GenerateKeyAsync(NamedAlgorithm.X25519, false, KeyUsages.DeriveBits).ConfigureAwait(false);
        byte[] ephemeralPublic = await subtle.ExportKeyAsync(KeyFormat.Raw, ephemeral.PublicKey).ConfigureAwait(false);
        byte[] header = MessageFormat.BuildHeader(suite, ephemeralPublic);
        try
        {
            (CryptoKey key, byte[] iv) = await DeriveMessageKeyAsync(suite, ephemeral.PrivateKey, recipientKey, ephemeralPublic, recipient.AgreementKey).ConfigureAwait(false);
            return new Envelope(header, key, iv);
        }
        catch (WebCryptoException ex)
        {
            throw new MessageFormatException("The recipient's agreement key cannot be used.", ex);
        }
    }

    /// <summary>Encrypts <paramref name="inner"/> and returns <c>header || ciphertext</c>.</summary>
    internal async Task<byte[]> EncryptAsync(Envelope envelope, ReadOnlyMemory<byte> inner)
    {
        var parameters = new AesGcmParams(envelope.Iv) { AdditionalData = envelope.Header };
        byte[] ciphertext = await subtle.EncryptAsync(parameters, envelope.Key, inner).ConfigureAwait(false);
        return [.. envelope.Header, .. ciphertext];
    }

    /// <summary>Checks the header, derives the message key and decrypts. Returns the header and the inner plaintext.</summary>
    internal async Task<(byte[] Header, byte[] Inner)> DecryptAsync(ReadOnlyMemory<byte> sealedMessage, PrivateIdentity recipient)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        if (sealedMessage.Length > options.MaxMessageSize)
        {
            throw new MessageFormatException($"The message is {sealedMessage.Length} bytes, more than the maximum of {options.MaxMessageSize}.");
        }

        CipherSuite suite = MessageFormat.ParseHeader(sealedMessage.Span);
        if (!suite.Equals(recipient.Suite))
        {
            throw new UnsupportedSuiteException($"The message uses cipher suite {suite.Name} but the recipient {recipient.Suite.Name}.");
        }

        suite.EnsureImplemented();
        int headerLength = MessageFormat.HeaderLength(suite);
        byte[] header = sealedMessage[..headerLength].ToArray();
        ReadOnlyMemory<byte> ephemeralPublic = sealedMessage[MessageFormat.HeaderPrefixLength..headerLength];

        CryptoKey ephemeralKey;
        try
        {
            ephemeralKey = await subtle.ImportKeyAsync(KeyFormat.Raw, ephemeralPublic, NamedAlgorithm.X25519, true, KeyUsages.None).ConfigureAwait(false);
        }
        catch (WebCryptoException ex)
        {
            throw new MessageFormatException("The message's ephemeral key is not a valid key.", ex);
        }

        using (ephemeralKey)
        {
            CryptoKey key;
            byte[] iv;
            try
            {
                (key, iv) = await DeriveMessageKeyAsync(suite, recipient.AgreementKey, ephemeralKey, ephemeralPublic, recipient.PublicIdentity.AgreementKey).ConfigureAwait(false);
            }
            catch (WebCryptoException ex)
            {
                // For example a low-order ephemeral key, whose shared secret is all zero.
                throw new MessageAuthenticationException("The message could not be authenticated.", ex);
            }

            using (key)
            {
                try
                {
                    var parameters = new AesGcmParams(iv) { AdditionalData = header };
                    byte[] inner = await subtle.DecryptAsync(parameters, key, sealedMessage[headerLength..]).ConfigureAwait(false);
                    return (header, inner);
                }
                catch (WebCryptoException ex)
                {
                    throw new MessageAuthenticationException("The message could not be authenticated.", ex);
                }
            }
        }
    }

    /// <summary>X25519, then HKDF-SHA-256 to a non-extractable AES-256-GCM key and a 12-byte IV (section 6.2).</summary>
    private async Task<(CryptoKey Key, byte[] Iv)> DeriveMessageKeyAsync(
        CipherSuite suite,
        CryptoKey privateKey,
        CryptoKey publicKey,
        ReadOnlyMemory<byte> ephemeralPublic,
        ReadOnlyMemory<byte> recipientAgreementPublic)
    {
        byte[] salt = MessageFormat.HkdfSalt(ephemeralPublic.Span, recipientAgreementPublic.Span);
        byte[] shared = await subtle.DeriveBitsAsync(EcdhKeyDeriveParams.X25519(publicKey), privateKey, null).ConfigureAwait(false);
        byte[]? okm = null;
        try
        {
            using CryptoKey ikm = await subtle.ImportKeyAsync(KeyFormat.Raw, shared, NamedAlgorithm.Hkdf, false, KeyUsages.DeriveBits).ConfigureAwait(false);
            var hkdf = new HkdfParams(DigestAlgorithm.Sha256, salt, MessageFormat.HkdfInfo(suite));
            okm = await subtle.DeriveBitsAsync(hkdf, ikm, (MessageFormat.KeyLength + MessageFormat.IvLength) * 8).ConfigureAwait(false);
            CryptoKey key = await subtle.ImportKeyAsync(
                KeyFormat.Raw,
                okm.AsMemory(0, MessageFormat.KeyLength),
                NamedAlgorithm.AesGcm,
                false,
                KeyUsages.Encrypt | KeyUsages.Decrypt).ConfigureAwait(false);
            return (key, okm[MessageFormat.KeyLength..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            if (okm is not null)
            {
                CryptographicOperations.ZeroMemory(okm);
            }
        }
    }

    /// <summary>The per-message values a sender needs: the header, and the AES key and IV derived for it.</summary>
    internal sealed class Envelope(byte[] header, CryptoKey key, byte[] iv) : IDisposable
    {
        public byte[] Header { get; } = header;

        public CryptoKey Key { get; } = key;

        public byte[] Iv { get; } = iv;

        public void Dispose() => Key.Dispose();
    }
}
