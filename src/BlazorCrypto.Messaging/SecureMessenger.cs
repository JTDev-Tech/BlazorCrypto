using System.Text.Json.Serialization.Metadata;
using BlazorCrypto.Messaging.Serialization;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.Messaging;

/// <summary>The default <see cref="ISecureMessenger"/>. Register it with <c>services.AddSecureMessaging()</c>.</summary>
public sealed class SecureMessenger : ISecureMessenger
{
    private readonly ISubtleCrypto subtle;
    private readonly SecureMessagingOptions options;

    /// <summary>Creates a messenger.</summary>
    /// <param name="crypto">The browser's <c>crypto</c>, for random values and <c>crypto.subtle</c>.</param>
    /// <param name="options">The options.</param>
    public SecureMessenger(ICrypto crypto, IOptions<SecureMessagingOptions> options)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        ArgumentNullException.ThrowIfNull(options);
        subtle = crypto.Subtle;
        this.options = options.Value;
    }

    /// <inheritdoc/>
    public Task<PrivateIdentity> CreateIdentityAsync(CipherSuite suite, bool extractable) => throw new NotImplementedException();

    /// <inheritdoc/>
    public Task<PrivateIdentity> ImportIdentityAsync(PrivateIdentityData data, bool extractable = false) => throw new NotImplementedException();

    /// <inheritdoc/>
    public Task<SealedMessage> SealAsync<T>(T message, IMessageSerializer<T> serializer, PrivateIdentity sender, PublicIdentity recipient, SealOptions? options = null) =>
        throw new NotImplementedException();

    /// <inheritdoc/>
    public Task<SealedMessage> SealAsync<T>(T message, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity sender, PublicIdentity recipient, SealOptions? options = null) =>
        SealAsync(message, new JsonMessageSerializer<T>(jsonTypeInfo), sender, recipient, options);

    /// <inheritdoc/>
    public Task<OpenedMessage<T>> OpenAsync<T>(ReadOnlyMemory<byte> sealedMessage, IMessageSerializer<T> serializer, PrivateIdentity recipient, ISenderResolver senders) =>
        throw new NotImplementedException();

    /// <inheritdoc/>
    public Task<OpenedMessage<T>> OpenAsync<T>(ReadOnlyMemory<byte> sealedMessage, IMessageSerializer<T> serializer, PrivateIdentity recipient, PublicIdentity expectedSender) =>
        throw new NotImplementedException();

    /// <inheritdoc/>
    public Task<OpenedMessage<T>> OpenAsync<T>(ReadOnlyMemory<byte> sealedMessage, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity recipient, ISenderResolver senders) =>
        OpenAsync(sealedMessage, new JsonMessageSerializer<T>(jsonTypeInfo), recipient, senders);

    // Kept for the implementation; referenced so the skeleton builds without unused-field warnings.
    internal ISubtleCrypto Subtle => subtle;

    internal SecureMessagingOptions Options => options;
}
