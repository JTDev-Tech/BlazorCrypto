using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json.Serialization.Metadata;
using BlazorCrypto.Messaging.Internal;
using BlazorCrypto.Messaging.Serialization;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.Messaging;

/// <summary>The default <see cref="ISecureMessenger"/>. Register it with <c>services.AddSecureMessaging()</c>.</summary>
public sealed partial class SecureMessenger : ISecureMessenger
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

    /// <summary>
    /// Test hook for the fixed test vectors (design section 11): when set, it supplies the ephemeral key pair instead
    /// of a freshly generated one. Never set it outside tests: reusing an ephemeral key reuses the key-wrapping keys.
    /// </summary>
    internal Func<CipherSuite, Task<CryptoKeyPair>>? EphemeralKeySource { get; set; }

    /// <summary>
    /// Test hook for the fixed test vectors: when set, it fills the random values of a message instead of
    /// <c>crypto.getRandomValues</c>. The purpose is <c>"content-key"</c>, <c>"content-iv"</c> or <c>"message-id"</c>.
    /// </summary>
    internal RandomFill? RandomSource { get; set; }

    /// <summary>Fills <paramref name="destination"/> with the value for <paramref name="purpose"/>, for <see cref="RandomSource"/>.</summary>
    internal delegate void RandomFill(string purpose, Span<byte> destination);

    /// <inheritdoc/>
    public Task<PrivateIdentity> CreateIdentityAsync(CipherSuite suite, bool extractable) => CreateIdentityAsync(suite, extractable, rotatable: false);

    /// <inheritdoc/>
    public async Task<PrivateIdentity> CreateIdentityAsync(CipherSuite suite, bool extractable, bool rotatable)
    {
        ArgumentNullException.ThrowIfNull(suite);
        if (rotatable && !extractable)
        {
            throw new ArgumentException(
                "A rotatable identity must be extractable: its next keys live only in the password backup, which needs to wrap them.", nameof(extractable));
        }

        NextKeys current = await GenerateKeysAsync(suite, extractable).ConfigureAwait(false);
        NextKeys? next = null;
        try
        {
            if (!rotatable)
            {
                return new PrivateIdentity(current.PublicKeys, current.SigningKey, current.AgreementKey, extractable);
            }

            next = await GenerateKeysAsync(suite, extractable: true).ConfigureAwait(false);
            var identity = new PublicIdentity(suite, current.PublicKeys.SigningKey.Span, current.PublicKeys.AgreementKey.Span, PublicIdentity.Commitment(next.PublicKeys));
            return new PrivateIdentity(identity, current.SigningKey, current.AgreementKey, extractable, next);
        }
        catch
        {
            current.Dispose();
            next?.Dispose();
            throw;
        }
    }

    /// <summary>Generates a signing and an agreement key pair; the public half has no commitment.</summary>
    private async Task<NextKeys> GenerateKeysAsync(CipherSuite suite, bool extractable)
    {
        CryptoKeyPair? signing = null;
        CryptoKeyPair? agreement = null;
        try
        {
            signing = await subtle.GenerateKeyAsync(suite.SigningKeyGen, extractable, KeyUsages.Sign | KeyUsages.Verify).ConfigureAwait(false);
            agreement = await subtle.GenerateKeyAsync(suite.AgreementKeyGen, extractable, KeyUsages.DeriveBits).ConfigureAwait(false);
            byte[] signingPublic = await subtle.ExportKeyAsync(KeyFormat.Raw, signing.PublicKey).ConfigureAwait(false);
            byte[] agreementPublic = await subtle.ExportKeyAsync(KeyFormat.Raw, agreement.PublicKey).ConfigureAwait(false);
            var identity = new PublicIdentity(suite, signingPublic, agreementPublic);
            signing.PublicKey.Dispose();
            agreement.PublicKey.Dispose();
            return new NextKeys(identity, signing.PrivateKey, agreement.PrivateKey);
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
    public Task<SealedMessage> SealAsync<T>(T message, IMessageSerializer<T> serializer, PrivateIdentity sender, PublicIdentity recipient, SealOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        return SealAsync(message, serializer, sender, [recipient], options);
    }

    /// <inheritdoc/>
    public Task<SealedMessage> SealAsync<T>(T message, IMessageSerializer<T> serializer, PrivateIdentity sender, IReadOnlyList<PublicIdentity> recipients, SealOptions? options = null) =>
        SealCoreAsync(message, serializer, sender, recipients, options, MessageFormat.NoFlags);

    /// <summary>Seals an ordinary message, or with <see cref="MessageFormat.DisclosureFlag"/> a disclosure's key message.</summary>
    private async Task<SealedMessage> SealCoreAsync<T>(
        T message, IMessageSerializer<T> serializer, PrivateIdentity sender, IReadOnlyList<PublicIdentity> recipients, SealOptions? options, byte flags)
    {
        ArgumentNullException.ThrowIfNull(serializer);
        ArgumentNullException.ThrowIfNull(sender);
        CipherSuite suite = sender.Suite;
        List<PublicIdentity> to = ResolveRecipients(sender, recipients, options?.IncludeSender ?? false);
        if (options?.RecipientHints ?? false)
        {
            flags |= MessageFormat.HintsFlag;
        }

        MessagePadding padding = options?.Padding ?? MessagePadding.None;
        if (padding is not (MessagePadding.None or MessagePadding.Padme))
        {
            throw new ArgumentException($"Unknown padding {padding}.", nameof(options));
        }

        // Content can be at most the cap minus the fixed overhead; the writer stops the serializer at that point.
        var content = new LimitedBufferWriter(Math.Max(0, this.options.MaxMessageSize - MessageFormat.MinMessageLength(suite, to.Count, to.Count, flags)));
        byte[]? inner = null;
        byte[] contentKey = new byte[MessageFormat.KeyLength];
        try
        {
            var attachments = new AttachmentCollection();
            serializer.Serialize(message, content, attachments);

            int fixedLength = MessageFormat.InnerFixedLength(suite, to.Count);
            long bodyLength = MessageFormat.BodyLength(content.WrittenCount, attachments);
            long innerLength = fixedLength + bodyLength;
            if (padding == MessagePadding.Padme)
            {
                innerLength = MessageFormat.PadmeLength(innerLength);
            }

            long totalLength = MessageFormat.EnvelopeLength(suite, to.Count, to.Count, flags) + innerLength + MessageFormat.TagLength;
            if (totalLength > this.options.MaxMessageSize)
            {
                throw new MessageFormatException($"The sealed message would be {totalLength} bytes, more than the maximum of {this.options.MaxMessageSize}.");
            }

            inner = new byte[innerLength];
            MessageFormat.WriteBody(inner.AsSpan(fixedLength, (int)bodyLength), content.WrittenSpan, attachments);

            // The content key is random and wrapped for each recipient (section 6.2).
            byte[] contentIv = new byte[MessageFormat.IvLength];
            byte[] messageId = new byte[MessageFormat.MessageIdLength];
            await EnsureRandomReadyAsync().ConfigureAwait(false);
            Fill("content-key", contentKey);
            Fill("content-iv", contentIv);
            Fill("message-id", messageId);
            (byte[] envelope, byte[] header) = await CreateEnvelopeAsync(suite, to, contentKey, contentIv, flags).ConfigureAwait(false);

            long sentAt = this.options.TimeProvider.GetUtcNow().ToUnixTimeMilliseconds();
            byte[] recipientFingerprints = [.. to.SelectMany(r => r.Fingerprint.ToArray())];
            MessageFormat.WriteInnerFields(inner, suite, messageId, sentAt, sender.PublicIdentity.Fingerprint.Span, recipientFingerprints);

            byte[] bodyHash = await subtle.DigestAsync(DigestAlgorithm.Sha256, inner.AsMemory(fixedLength, (int)bodyLength)).ConfigureAwait(false);
            byte[] signedData = MessageFormat.BuildSignedData(
                header,
                contentIv,
                recipientFingerprints,
                sender.PublicIdentity.Fingerprint.Span,
                messageId,
                sentAt,
                bodyHash);
            byte[] signature = await subtle.SignAsync(suite.SignAlgorithm, sender.SigningKey, signedData).ConfigureAwait(false);
            if (signature.Length != suite.SignatureLength)
            {
                throw new SecureMessagingException($"The browser returned a {signature.Length}-byte signature; suite {suite.Name} needs {suite.SignatureLength}.");
            }

            signature.CopyTo(inner, MessageFormat.SignatureOffset);
            using CryptoKey key = await ImportContentKeyAsync(contentKey).ConfigureAwait(false);
            var parameters = new AesGcmParams(contentIv) { AdditionalData = MessageFormat.ContentAad(header, contentIv) };
            byte[] ciphertext = await subtle.EncryptAsync(parameters, key, inner).ConfigureAwait(false);
            return new SealedMessage((byte[])[.. envelope, .. ciphertext], new Guid(messageId, bigEndian: true), suite);
        }
        finally
        {
            content.Clear();
            CryptographicOperations.ZeroMemory(contentKey);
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
    public Task<SealedMessage> SealAsync<T>(T message, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity sender, IReadOnlyList<PublicIdentity> recipients, SealOptions? options = null) =>
        SealAsync(message, new JsonMessageSerializer<T>(jsonTypeInfo), sender, recipients, options);

    /// <summary>Checks the recipients and adds the sender when asked to.</summary>
    private static List<PublicIdentity> ResolveRecipients(PrivateIdentity sender, IReadOnlyList<PublicIdentity> recipients, bool includeSender)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        var to = new List<PublicIdentity>(recipients.Count + 1);
        foreach (PublicIdentity recipient in recipients)
        {
            if (recipient is null)
            {
                throw new ArgumentException("The recipients must not contain null.", nameof(recipients));
            }

            if (!recipient.Suite.Equals(sender.Suite))
            {
                throw new UnsupportedSuiteException($"The sender uses cipher suite {sender.Suite.Name} and a recipient {recipient.Suite.Name}.");
            }

            if (to.Contains(recipient))
            {
                throw new ArgumentException("A recipient is listed twice.", nameof(recipients));
            }

            to.Add(recipient);
        }

        if (includeSender && !to.Contains(sender.PublicIdentity))
        {
            to.Add(sender.PublicIdentity);
        }

        if (to.Count is 0 or > MessageFormat.MaxRecipients)
        {
            throw new ArgumentException($"A message has 1 to {MessageFormat.MaxRecipients} recipients, not {to.Count}.", nameof(recipients));
        }

        return to;
    }

    private async Task EnsureRandomReadyAsync()
    {
        // GetRandomValues is synchronous and needs the JS module; any crypto.subtle call loads it.
        if (RandomSource is null && !Crypto.IsInitialized)
        {
            await Crypto.InitializeAsync().ConfigureAwait(false);
        }
    }

    private void Fill(string purpose, Span<byte> destination)
    {
        if (RandomSource is { } source)
        {
            source(purpose, destination);
        }
        else
        {
            crypto.GetRandomValues(destination);
        }
    }

    private Task<CryptoKey> ImportContentKeyAsync(ReadOnlyMemory<byte> contentKey) =>
        subtle.ImportKeyAsync(KeyFormat.Raw, contentKey, NamedAlgorithm.AesGcm, false, KeyUsages.Encrypt | KeyUsages.Decrypt);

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

    /// <inheritdoc/>
    public Task<OpenedMessage<T>> OpenAsync<T>(ReadOnlyMemory<byte> sealedMessage, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity recipient, PublicIdentity expectedSender) =>
        OpenAsync(sealedMessage, new JsonMessageSerializer<T>(jsonTypeInfo), recipient, expectedSender);

    private async Task<OpenedMessage<T>> OpenCoreAsync<T>(
        ReadOnlyMemory<byte> sealedMessage,
        IMessageSerializer<T> serializer,
        PrivateIdentity recipient,
        Func<ReadOnlyMemory<byte>, ValueTask<PublicIdentity?>> resolveSender,
        byte flags = MessageFormat.NoFlags,
        bool clearPlaintext = false)
    {
        ArgumentNullException.ThrowIfNull(serializer);
        ArgumentNullException.ThrowIfNull(recipient);

        Decrypted decrypted = await DecryptAsync(sealedMessage, recipient, flags).ConfigureAwait(false);
        byte[] inner = decrypted.Inner;
        bool succeeded = false;
        try
        {
            CipherSuite suite = recipient.Suite;
            InnerMessage fields = MessageFormat.ParseInner(inner, suite, decrypted.RecipientCount);

            // The signed recipient list must name this recipient at the position of the stanza it opened: a
            // recipient that re-encrypts the content to a third party can't add that party without breaking the
            // signature.
            if (!fields.RecipientFingerprints[decrypted.RecipientIndex].Span.SequenceEqual(recipient.PublicIdentity.Fingerprint.Span))
            {
                throw new MessageAuthenticationException("The message could not be authenticated.");
            }

            (T value, PublicIdentity sender) = await VerifyAndDeserializeAsync(
                fields, suite, decrypted.Header, decrypted.ContentIv, resolveSender, serializer).ConfigureAwait(false);
            succeeded = !clearPlaintext;
            return new OpenedMessage<T>(
                value,
                sender,
                new Guid(fields.MessageId.Span, bigEndian: true),
                DateTimeOffset.FromUnixTimeMilliseconds(fields.SentAt),
                [.. fields.RecipientFingerprints.Select(f => (ReadOnlyMemory<byte>)f.ToArray())]);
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

    /// <summary>
    /// Resolves the sender, checks its suite, verifies its signature over the parsed inner plaintext and, only then,
    /// deserializes the content (section 6.4).
    /// </summary>
    private async Task<(T Value, PublicIdentity Sender)> VerifyAndDeserializeAsync<T>(
        InnerMessage fields,
        CipherSuite suite,
        byte[] header,
        byte[] contentIv,
        Func<ReadOnlyMemory<byte>, ValueTask<PublicIdentity?>> resolveSender,
        IMessageSerializer<T> serializer)
    {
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
            contentIv,
            fields.RecipientFingerprintBytes.Span,
            fields.SenderFingerprint.Span,
            fields.MessageId.Span,
            fields.SentAt,
            bodyHash);
        CryptoKey verifyKey = await sender.GetVerifyKeyAsync(subtle).ConfigureAwait(false);
        bool valid;
        try
        {
            valid = await subtle.VerifyAsync(suite.SignAlgorithm, verifyKey, fields.Signature, signedData).ConfigureAwait(false);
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
        return (serializer.Deserialize(fields.Content.Span, attachments), sender);
    }

    /// <summary>
    /// Generates the ephemeral key, builds the header and wraps <paramref name="contentKey"/> for each recipient.
    /// Returns the envelope, <c>header || presence mask || stanzas || content IV</c> (section 6.1), and the header.
    /// </summary>
    private async Task<(byte[] Envelope, byte[] Header)> CreateEnvelopeAsync(
        CipherSuite suite, List<PublicIdentity> recipients, byte[] contentKey, byte[] contentIv, byte flags = MessageFormat.NoFlags)
    {
        using CryptoKeyPair ephemeral = EphemeralKeySource is { } source
            ? await source(suite).ConfigureAwait(false)
            : await subtle.GenerateKeyAsync(suite.AgreementKeyGen, false, KeyUsages.DeriveBits).ConfigureAwait(false);
        byte[] ephemeralPublic = await subtle.ExportKeyAsync(KeyFormat.Raw, ephemeral.PublicKey).ConfigureAwait(false);
        byte[] header = MessageFormat.BuildHeader(suite, recipients.Count, ephemeralPublic, flags);

        bool hints = (flags & MessageFormat.HintsFlag) != 0;
        var envelope = new List<byte>(MessageFormat.EnvelopeLength(suite, recipients.Count, recipients.Count, flags));
        envelope.AddRange(header);
        envelope.AddRange(MessageFormat.BuildMask(recipients.Count));
        foreach (PublicIdentity recipient in recipients)
        {
            CryptoKey recipientKey = await recipient.GetAgreementKeyAsync(subtle).ConfigureAwait(false);
            CryptoKey kek;
            byte[] iv;
            byte[] hint;
            try
            {
                (kek, iv, hint) = await DeriveMessageKeyAsync(suite, ephemeral.PrivateKey, recipientKey, ephemeralPublic, recipient.AgreementKey).ConfigureAwait(false);
            }
            catch (WebCryptoException ex)
            {
                throw new MessageFormatException("A recipient's agreement key cannot be used.", ex);
            }

            using (kek)
            {
                // Section 6.2.1: a hinted stanza is hint || wrapped key, with the hint in the associated data.
                byte[] aad = hints ? MessageFormat.StanzaAad(header, hint) : header;
                byte[] stanza = await subtle.EncryptAsync(new AesGcmParams(iv) { AdditionalData = aad }, kek, contentKey).ConfigureAwait(false);
                if (hints)
                {
                    envelope.AddRange(hint);
                }

                envelope.AddRange(stanza);
            }
        }

        envelope.AddRange(contentIv);
        return ([.. envelope], header);
    }

    /// <summary>
    /// For tests: encrypts an inner plaintext as it is (already signed, or not) to <paramref name="recipients"/> with a
    /// fresh ephemeral key and content key, as someone who decrypted a message could do to forward it.
    /// </summary>
    internal async Task<byte[]> EncryptInnerAsync(CipherSuite suite, IReadOnlyList<PublicIdentity> recipients, ReadOnlyMemory<byte> inner)
    {
        byte[] contentKey = new byte[MessageFormat.KeyLength];
        byte[] contentIv = new byte[MessageFormat.IvLength];
        await EnsureRandomReadyAsync().ConfigureAwait(false);
        crypto.GetRandomValues(contentKey);
        crypto.GetRandomValues(contentIv);
        (byte[] envelope, byte[] header) = await CreateEnvelopeAsync(suite, [.. recipients], contentKey, contentIv).ConfigureAwait(false);
        using CryptoKey key = await ImportContentKeyAsync(contentKey).ConfigureAwait(false);
        var parameters = new AesGcmParams(contentIv) { AdditionalData = MessageFormat.ContentAad(header, contentIv) };
        byte[] ciphertext = await subtle.EncryptAsync(parameters, key, inner).ConfigureAwait(false);
        return [.. envelope, .. ciphertext];
    }

    /// <summary>The result of <see cref="DecryptAsync"/>.</summary>
    /// <param name="Header">The header, which the signature covers.</param>
    /// <param name="ContentIv">The content IV, which the signature covers.</param>
    /// <param name="RecipientCount">How many recipients the message was sealed to, removed ones included.</param>
    /// <param name="RecipientIndex">The position, in sealing order, of the stanza the recipient opened.</param>
    /// <param name="Inner">The inner plaintext. Not yet verified.</param>
    /// <param name="ContentKey">The content key, only when asked for; the caller clears it.</param>
    internal sealed record Decrypted(byte[] Header, byte[] ContentIv, int RecipientCount, int RecipientIndex, byte[] Inner, byte[]? ContentKey = null);

    /// <summary>
    /// Checks the header and presence mask, finds the stanza that <paramref name="recipient"/> can unwrap and
    /// decrypts the content. Does not verify the signature.
    /// </summary>
    internal async Task<Decrypted> DecryptAsync(
        ReadOnlyMemory<byte> sealedMessage, PrivateIdentity recipient, byte flags = MessageFormat.NoFlags, bool keepContentKey = false)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        if (sealedMessage.Length > options.MaxMessageSize)
        {
            throw new MessageFormatException($"The message is {sealedMessage.Length} bytes, more than the maximum of {options.MaxMessageSize}.");
        }

        Envelope envelope = MessageFormat.ParseEnvelope(sealedMessage.Span, flags);
        CipherSuite suite = envelope.Suite;
        if (!suite.Equals(recipient.Suite))
        {
            throw new UnsupportedSuiteException($"The message uses cipher suite {suite.Name} but the recipient {recipient.Suite.Name}.");
        }

        byte[] header = sealedMessage[..envelope.HeaderLength].ToArray();
        byte[] contentIv = sealedMessage.Slice(envelope.IvOffset, MessageFormat.IvLength).ToArray();
        ReadOnlyMemory<byte> ephemeralPublic = sealedMessage[MessageFormat.HeaderPrefixLength..envelope.HeaderLength];

        CryptoKey ephemeralKey;
        try
        {
            ephemeralKey = await subtle.ImportKeyAsync(KeyFormat.Raw, ephemeralPublic, suite.AgreementKeyImport, true, KeyUsages.None).ConfigureAwait(false);
        }
        catch (WebCryptoException ex)
        {
            throw new MessageFormatException("The message's ephemeral key is not a valid key.", ex);
        }

        byte[]? contentKey = null;
        int recipientIndex = -1;
        try
        {
            using (ephemeralKey)
            {
                CryptoKey kek;
                byte[] iv;
                byte[] hint;
                try
                {
                    (kek, iv, hint) = await DeriveMessageKeyAsync(suite, recipient.AgreementKey, ephemeralKey, ephemeralPublic, recipient.PublicIdentity.AgreementKey).ConfigureAwait(false);
                }
                catch (WebCryptoException ex)
                {
                    // For example a low-order ephemeral key, whose shared secret is all zero.
                    throw new MessageAuthenticationException("The message could not be authenticated.", ex);
                }

                // Stanzas don't say whom they are for, so the recipient tries each: only its own one authenticates.
                // With hints, only the stanzas whose hint matches this identity's are tried (section 6.2.1).
                using (kek)
                {
                    var parameters = new AesGcmParams(iv) { AdditionalData = envelope.HasHints ? MessageFormat.StanzaAad(header, hint) : header };
                    int hintLength = envelope.HasHints ? MessageFormat.HintLength : 0;
                    for (int position = 0; position < envelope.PresentIndices.Length && contentKey is null; position++)
                    {
                        int offset = envelope.StanzaOffset(position);
                        if (envelope.HasHints && !sealedMessage.Span.Slice(offset, hintLength).SequenceEqual(hint))
                        {
                            continue;
                        }

                        ReadOnlyMemory<byte> stanza = sealedMessage.Slice(offset + hintLength, MessageFormat.StanzaLength);
                        try
                        {
                            contentKey = await subtle.DecryptAsync(parameters, kek, stanza).ConfigureAwait(false);
                            recipientIndex = envelope.PresentIndices[position];
                        }
                        catch (WebCryptoException)
                        {
                            // Someone else's stanza, or a changed one.
                        }
                    }
                }
            }

            if (contentKey is null)
            {
                throw new MessageAuthenticationException("The message could not be authenticated: it is not addressed to this identity, or it was changed.");
            }

            using CryptoKey key = await ImportContentKeyAsync(contentKey).ConfigureAwait(false);
            try
            {
                var parameters = new AesGcmParams(contentIv) { AdditionalData = MessageFormat.ContentAad(header, contentIv) };
                byte[] inner = await subtle.DecryptAsync(parameters, key, sealedMessage[envelope.Length..]).ConfigureAwait(false);
                Decrypted result = new(header, contentIv, envelope.RecipientCount, recipientIndex, inner, keepContentKey ? contentKey : null);
                if (keepContentKey)
                {
                    contentKey = null; // the caller clears it
                }

                return result;
            }
            catch (WebCryptoException ex)
            {
                throw new MessageAuthenticationException("The message could not be authenticated.", ex);
            }
        }
        finally
        {
            if (contentKey is not null)
            {
                CryptographicOperations.ZeroMemory(contentKey);
            }
        }
    }

    /// <inheritdoc/>
    public async Task<byte[]> RemoveRecipientAsync(ReadOnlyMemory<byte> sealedMessage, PrivateIdentity opener, ReadOnlyMemory<byte> fingerprint)
    {
        ArgumentNullException.ThrowIfNull(opener);
        if (fingerprint.Length != MessageFormat.FingerprintLength)
        {
            throw new ArgumentException($"A fingerprint is {MessageFormat.FingerprintLength} bytes.", nameof(fingerprint));
        }

        Decrypted decrypted = await DecryptAsync(sealedMessage, opener).ConfigureAwait(false);
        try
        {
            InnerMessage fields = MessageFormat.ParseInner(decrypted.Inner, opener.Suite, decrypted.RecipientCount);

            // As when opening: the list must name the opener at the position of the stanza it opened, or the
            // stanzas were moved and the list's positions can't be trusted to find the one to remove.
            if (!fields.RecipientFingerprints[decrypted.RecipientIndex].Span.SequenceEqual(opener.PublicIdentity.Fingerprint.Span))
            {
                throw new MessageAuthenticationException("The message could not be authenticated.");
            }

            int index = -1;
            for (int i = 0; i < fields.RecipientFingerprints.Count && index < 0; i++)
            {
                if (fields.RecipientFingerprints[i].Span.SequenceEqual(fingerprint.Span))
                {
                    index = i;
                }
            }

            if (index < 0)
            {
                throw new ArgumentException("The message was not sealed to this fingerprint.", nameof(fingerprint));
            }

            return MessageFormat.RemoveRecipient(sealedMessage.Span, index);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(decrypted.Inner);
        }
    }

    /// <summary>X25519 or ECDH, then HKDF-SHA-256 to a non-extractable AES-256-GCM key and a 12-byte IV (section 6.2).</summary>
    private async Task<(CryptoKey Key, byte[] Iv, byte[] Hint)> DeriveMessageKeyAsync(
        CipherSuite suite,
        CryptoKey privateKey,
        CryptoKey publicKey,
        ReadOnlyMemory<byte> ephemeralPublic,
        ReadOnlyMemory<byte> recipientAgreementPublic)
    {
        byte[] salt = MessageFormat.HkdfSalt(ephemeralPublic.Span, recipientAgreementPublic.Span);
        byte[] shared = await subtle.DeriveBitsAsync(suite.AgreementParams(publicKey), privateKey, suite.SharedSecretBits).ConfigureAwait(false);
        byte[]? okm = null;
        try
        {
            using CryptoKey ikm = await subtle.ImportKeyAsync(KeyFormat.Raw, shared, NamedAlgorithm.Hkdf, false, KeyUsages.DeriveBits).ConfigureAwait(false);
            var hkdf = new HkdfParams(DigestAlgorithm.Sha256, salt, MessageFormat.HkdfInfo(suite));
            // HKDF output is prefix-stable, so the key and IV are the same whether or not the message has hints.
            okm = await subtle.DeriveBitsAsync(hkdf, ikm, MessageFormat.KeyDerivationLength * 8).ConfigureAwait(false);
            CryptoKey key = await subtle.ImportKeyAsync(
                KeyFormat.Raw,
                okm.AsMemory(0, MessageFormat.KeyLength),
                NamedAlgorithm.AesGcm,
                false,
                KeyUsages.Encrypt | KeyUsages.Decrypt).ConfigureAwait(false);
            return (key, okm[MessageFormat.KeyLength..(MessageFormat.KeyLength + MessageFormat.IvLength)], okm[(MessageFormat.KeyLength + MessageFormat.IvLength)..]);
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
}
