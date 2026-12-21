using System.Security.Cryptography;
using System.Text.Json.Serialization.Metadata;
using BlazorCrypto.Messaging.Internal;
using BlazorCrypto.Messaging.Serialization;

namespace BlazorCrypto.Messaging;

// Disclosing a sealed message to a third party (section 6.8 of docs/messaging-design.md).
public sealed partial class SecureMessenger
{
    /// <inheritdoc/>
    public Task<SealedDisclosure> DiscloseAsync(ReadOnlyMemory<byte> sealedMessage, PrivateIdentity discloser, PublicIdentity recipient, SealOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        return DiscloseAsync(sealedMessage, discloser, [recipient], options);
    }

    /// <inheritdoc/>
    public async Task<SealedDisclosure> DiscloseAsync(
        ReadOnlyMemory<byte> sealedMessage, PrivateIdentity discloser, IReadOnlyList<PublicIdentity> recipients, SealOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(discloser);
        ArgumentNullException.ThrowIfNull(recipients);

        Decrypted decrypted = await DecryptAsync(sealedMessage, discloser, keepContentKey: true).ConfigureAwait(false);
        try
        {
            InnerMessage fields = MessageFormat.ParseInner(decrypted.Inner, discloser.Suite, decrypted.RecipientCount);

            // As when opening: the signed list must name the discloser at the position of the stanza it opened.
            if (!fields.RecipientFingerprints[decrypted.RecipientIndex].Span.SequenceEqual(discloser.PublicIdentity.Fingerprint.Span))
            {
                throw new MessageAuthenticationException("The message could not be authenticated.");
            }

            byte[] original = MessageFormat.ExtractOriginal(sealedMessage.Span);
            var messageId = new Guid(fields.MessageId.Span, bigEndian: true);
            return await CreateDisclosureAsync(original, decrypted.ContentKey!, discloser, recipients, options, messageId).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(decrypted.Inner);
            CryptographicOperations.ZeroMemory(decrypted.ContentKey);
        }
    }

    /// <summary>
    /// Builds a package from an original and its content key, as <see cref="DiscloseAsync(ReadOnlyMemory{byte}, PrivateIdentity, IReadOnlyList{PublicIdentity}, SealOptions?)"/>
    /// does after opening the message. Internal so tests can pair keys and originals that don't belong together.
    /// </summary>
    internal async Task<SealedDisclosure> CreateDisclosureAsync(
        byte[] original, byte[] contentKey, PrivateIdentity discloser, IReadOnlyList<PublicIdentity> recipients, SealOptions? options, Guid messageId)
    {
        byte[] originalHash = await subtle.DigestAsync(DigestAlgorithm.Sha256, original).ConfigureAwait(false);
        SealedMessage keyMessage = await SealCoreAsync(
            new DisclosureKey(contentKey, originalHash), DisclosureKeySerializer.Instance, discloser, recipients, options, MessageFormat.DisclosureFlag).ConfigureAwait(false);
        if (keyMessage.Data.Length > DisclosureFormat.MaxKeyMessageLength)
        {
            throw new MessageFormatException($"The disclosure's key message is {keyMessage.Data.Length} bytes, more than {DisclosureFormat.MaxKeyMessageLength}.");
        }

        return new SealedDisclosure(DisclosureFormat.BuildPackage(keyMessage.Data.Span, original), keyMessage.MessageId, messageId, discloser.Suite);
    }

    /// <inheritdoc/>
    public Task<OpenedDisclosure<T>> OpenDisclosureAsync<T>(ReadOnlyMemory<byte> package, IMessageSerializer<T> serializer, PrivateIdentity recipient, ISenderResolver senders)
    {
        ArgumentNullException.ThrowIfNull(senders);
        return OpenDisclosureCoreAsync(package, serializer, recipient, senders.ResolveAsync, senders.ResolveAsync);
    }

    /// <inheritdoc/>
    public Task<OpenedDisclosure<T>> OpenDisclosureAsync<T>(
        ReadOnlyMemory<byte> package, IMessageSerializer<T> serializer, PrivateIdentity recipient, PublicIdentity expectedDiscloser, PublicIdentity expectedSender)
    {
        ArgumentNullException.ThrowIfNull(expectedDiscloser);
        ArgumentNullException.ThrowIfNull(expectedSender);
        return OpenDisclosureCoreAsync(package, serializer, recipient, Expect(expectedDiscloser), Expect(expectedSender));
    }

    /// <inheritdoc/>
    public Task<OpenedDisclosure<T>> OpenDisclosureAsync<T>(ReadOnlyMemory<byte> package, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity recipient, ISenderResolver senders) =>
        OpenDisclosureAsync(package, new JsonMessageSerializer<T>(jsonTypeInfo), recipient, senders);

    /// <inheritdoc/>
    public Task<OpenedDisclosure<T>> OpenDisclosureAsync<T>(
        ReadOnlyMemory<byte> package, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity recipient, PublicIdentity expectedDiscloser, PublicIdentity expectedSender) =>
        OpenDisclosureAsync(package, new JsonMessageSerializer<T>(jsonTypeInfo), recipient, expectedDiscloser, expectedSender);

    private static Func<ReadOnlyMemory<byte>, ValueTask<PublicIdentity?>> Expect(PublicIdentity expected) =>
        fingerprint => ValueTask.FromResult(fingerprint.Span.SequenceEqual(expected.Fingerprint.Span) ? expected : null);

    private async Task<OpenedDisclosure<T>> OpenDisclosureCoreAsync<T>(
        ReadOnlyMemory<byte> package,
        IMessageSerializer<T> serializer,
        PrivateIdentity recipient,
        Func<ReadOnlyMemory<byte>, ValueTask<PublicIdentity?>> resolveDiscloser,
        Func<ReadOnlyMemory<byte>, ValueTask<PublicIdentity?>> resolveSender)
    {
        ArgumentNullException.ThrowIfNull(serializer);
        ArgumentNullException.ThrowIfNull(recipient);
        if (package.Length > (long)options.MaxMessageSize + DisclosureFormat.PrefixLength + DisclosureFormat.MaxKeyMessageLength)
        {
            throw new MessageFormatException($"The disclosure package is {package.Length} bytes, more than the maximum message size allows.");
        }

        (ReadOnlyMemory<byte> keyMessage, ReadOnlyMemory<byte> original) = DisclosureFormat.ParsePackage(package);

        // 1. The key message: sealed to this recipient and signed by the discloser.
        OpenedMessage<DisclosureKey> key = await OpenCoreAsync(
            keyMessage, DisclosureKeySerializer.Instance, recipient, resolveDiscloser, MessageFormat.DisclosureFlag, clearPlaintext: true).ConfigureAwait(false);
        byte[] contentKey = key.Message.ContentKey;
        byte[]? inner = null;
        bool succeeded = false;
        try
        {
            // 2. The key belongs to this original: the discloser signed its hash.
            byte[] originalHash = await subtle.DigestAsync(DigestAlgorithm.Sha256, original).ConfigureAwait(false);
            if (!CryptographicOperations.FixedTimeEquals(originalHash, key.Message.OriginalHash))
            {
                throw new MessageAuthenticationException("The disclosed message is not the one the discloser disclosed.");
            }

            // 3. Decrypt the original with the disclosed key.
            (CipherSuite suite, int recipientCount, int headerLength) = MessageFormat.ParseOriginal(original.Span);
            if (!suite.Equals(recipient.Suite))
            {
                throw new UnsupportedSuiteException($"The disclosed message uses cipher suite {suite.Name} but the recipient {recipient.Suite.Name}.");
            }

            byte[] header = original[..headerLength].ToArray();
            byte[] contentIv = original.Slice(headerLength, MessageFormat.IvLength).ToArray();
            using (CryptoKey aes = await ImportContentKeyAsync(contentKey).ConfigureAwait(false))
            {
                try
                {
                    var parameters = new AesGcmParams(contentIv) { AdditionalData = MessageFormat.ContentAad(header, contentIv) };
                    inner = await subtle.DecryptAsync(parameters, aes, original[(headerLength + MessageFormat.IvLength)..]).ConfigureAwait(false);
                }
                catch (WebCryptoException ex)
                {
                    throw new MessageAuthenticationException("The disclosed message could not be authenticated.", ex);
                }
            }

            // 4. The discloser was one of the original's recipients, as signed by its sender.
            InnerMessage fields = MessageFormat.ParseInner(inner, suite, recipientCount);
            if (!fields.RecipientFingerprints.Any(f => f.Span.SequenceEqual(key.Sender.Fingerprint.Span)))
            {
                throw new MessageAuthenticationException("The discloser was not a recipient of the disclosed message.");
            }

            // 5. The original sender's signature, then the content.
            (T value, PublicIdentity sender) = await VerifyAndDeserializeAsync(fields, suite, header, contentIv, resolveSender, serializer).ConfigureAwait(false);
            succeeded = true;
            return new OpenedDisclosure<T>(
                value,
                sender,
                new Guid(fields.MessageId.Span, bigEndian: true),
                DateTimeOffset.FromUnixTimeMilliseconds(fields.SentAt),
                [.. fields.RecipientFingerprints.Select(f => (ReadOnlyMemory<byte>)f.ToArray())],
                key.Sender,
                key.MessageId,
                key.SentAt);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contentKey);
            if (!succeeded && inner is not null)
            {
                CryptographicOperations.ZeroMemory(inner);
            }
        }
    }
}
