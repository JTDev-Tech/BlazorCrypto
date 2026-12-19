using System.Text.Json.Serialization.Metadata;
using BlazorCrypto.Messaging.Serialization;

namespace BlazorCrypto.Messaging;

/// <summary>
/// Seals messages for one recipient and opens messages sealed for you. See docs/messaging-design.md.
/// </summary>
/// <remarks>
/// Messages are stateless: each one has a fresh ephemeral key and the sender's signature, so they can be sent in any
/// order, over any channel. The library does not detect replays; deduplicate on <see cref="OpenedMessage{T}.MessageId"/>
/// if that matters to the app.
/// </remarks>
public interface ISecureMessenger
{
    /// <summary>Generates a new identity.</summary>
    /// <param name="suite">The cipher suite.</param>
    /// <param name="extractable">
    /// Whether the private keys can be wrapped. Pass <see langword="true"/> for a new user, so the identity can be
    /// protected with a PIN and backed up with a password (see <see cref="Protection.IIdentityProtector"/>).
    /// </param>
    Task<PrivateIdentity> CreateIdentityAsync(CipherSuite suite, bool extractable);

    /// <summary>Serializes, signs and encrypts <paramref name="message"/> for <paramref name="recipient"/>.</summary>
    /// <typeparam name="T">The message type.</typeparam>
    /// <param name="message">The message.</param>
    /// <param name="serializer">Turns the message into bytes.</param>
    /// <param name="sender">Your identity.</param>
    /// <param name="recipient">The recipient's identity, of the same suite as <paramref name="sender"/>.</param>
    /// <param name="options">Optional settings, such as padding.</param>
    /// <exception cref="UnsupportedSuiteException">The two identities use different suites.</exception>
    /// <exception cref="MessageFormatException">The message is larger than <see cref="SecureMessagingOptions.MaxMessageSize"/>.</exception>
    Task<SealedMessage> SealAsync<T>(T message, IMessageSerializer<T> serializer, PrivateIdentity sender, PublicIdentity recipient, SealOptions? options = null);

    /// <summary>Serializes with System.Text.Json, then signs and encrypts.</summary>
    /// <inheritdoc cref="SealAsync{T}(T, IMessageSerializer{T}, PrivateIdentity, PublicIdentity, SealOptions?)"/>
    Task<SealedMessage> SealAsync<T>(T message, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity sender, PublicIdentity recipient, SealOptions? options = null);

    /// <summary>Decrypts a message sealed for <paramref name="recipient"/>, verifies the sender and deserializes it.</summary>
    /// <typeparam name="T">The message type.</typeparam>
    /// <param name="sealedMessage">The sealed bytes.</param>
    /// <param name="serializer">Turns the bytes back into a message. Only called once the message is authenticated.</param>
    /// <param name="recipient">Your identity.</param>
    /// <param name="senders">Finds the sender's identity from its fingerprint, usually the app's contact list.</param>
    /// <exception cref="MessageFormatException">The data is malformed or too large.</exception>
    /// <exception cref="UnsupportedSuiteException">The suite is unknown or does not match <paramref name="recipient"/>.</exception>
    /// <exception cref="MessageAuthenticationException">Decryption or signature verification failed.</exception>
    /// <exception cref="UnknownSenderException"><paramref name="senders"/> does not know the sender.</exception>
    Task<OpenedMessage<T>> OpenAsync<T>(ReadOnlyMemory<byte> sealedMessage, IMessageSerializer<T> serializer, PrivateIdentity recipient, ISenderResolver senders);

    /// <summary>Opens a message that must come from <paramref name="expectedSender"/>.</summary>
    /// <typeparam name="T">The message type.</typeparam>
    /// <param name="sealedMessage">The sealed bytes.</param>
    /// <param name="serializer">Turns the bytes back into a message. Only called once the message is authenticated.</param>
    /// <param name="recipient">Your identity.</param>
    /// <param name="expectedSender">The only sender accepted; any other throws <see cref="UnknownSenderException"/>.</param>
    /// <exception cref="MessageFormatException">The data is malformed or too large.</exception>
    /// <exception cref="MessageAuthenticationException">Decryption or signature verification failed.</exception>
    /// <exception cref="UnknownSenderException">The message is from another sender.</exception>
    Task<OpenedMessage<T>> OpenAsync<T>(ReadOnlyMemory<byte> sealedMessage, IMessageSerializer<T> serializer, PrivateIdentity recipient, PublicIdentity expectedSender);

    /// <summary>Opens a message and deserializes it with System.Text.Json.</summary>
    /// <typeparam name="T">The message type.</typeparam>
    /// <param name="sealedMessage">The sealed bytes.</param>
    /// <param name="jsonTypeInfo">The source-generated JSON metadata for <typeparamref name="T"/>.</param>
    /// <param name="recipient">Your identity.</param>
    /// <param name="senders">Finds the sender's identity from its fingerprint.</param>
    Task<OpenedMessage<T>> OpenAsync<T>(ReadOnlyMemory<byte> sealedMessage, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity recipient, ISenderResolver senders);

    /// <summary>Opens a message that must come from <paramref name="expectedSender"/> and deserializes it with System.Text.Json.</summary>
    /// <typeparam name="T">The message type.</typeparam>
    /// <param name="sealedMessage">The sealed bytes.</param>
    /// <param name="jsonTypeInfo">The source-generated JSON metadata for <typeparamref name="T"/>.</param>
    /// <param name="recipient">Your identity.</param>
    /// <param name="expectedSender">The only sender accepted; any other throws <see cref="UnknownSenderException"/>.</param>
    Task<OpenedMessage<T>> OpenAsync<T>(ReadOnlyMemory<byte> sealedMessage, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity recipient, PublicIdentity expectedSender);
}
