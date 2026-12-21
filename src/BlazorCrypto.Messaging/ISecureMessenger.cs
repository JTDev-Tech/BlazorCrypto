using System.Text.Json.Serialization.Metadata;
using BlazorCrypto.Messaging.Serialization;

namespace BlazorCrypto.Messaging;

/// <summary>
/// Seals messages for one or more recipients and opens messages sealed for you. See docs/messaging-design.md.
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

    /// <summary>
    /// Serializes, signs and encrypts <paramref name="message"/> once for several <paramref name="recipients"/>. Each
    /// one can open it; each extra recipient adds about 80 bytes. To be able to open your own message, include your
    /// public identity or set <see cref="SealOptions.IncludeSender"/>.
    /// </summary>
    /// <typeparam name="T">The message type.</typeparam>
    /// <param name="message">The message.</param>
    /// <param name="serializer">Turns the message into bytes.</param>
    /// <param name="sender">Your identity.</param>
    /// <param name="recipients">1 to 64 identities, each listed once, of the same suite as <paramref name="sender"/>.</param>
    /// <param name="options">Optional settings, such as padding.</param>
    /// <exception cref="ArgumentException">No recipients, more than 64, or a recipient listed twice.</exception>
    /// <exception cref="UnsupportedSuiteException">A recipient uses a different suite from the sender.</exception>
    /// <exception cref="MessageFormatException">The message is larger than <see cref="SecureMessagingOptions.MaxMessageSize"/>.</exception>
    Task<SealedMessage> SealAsync<T>(T message, IMessageSerializer<T> serializer, PrivateIdentity sender, IReadOnlyList<PublicIdentity> recipients, SealOptions? options = null);

    /// <summary>Serializes with System.Text.Json, then signs and encrypts once for several recipients.</summary>
    /// <inheritdoc cref="SealAsync{T}(T, IMessageSerializer{T}, PrivateIdentity, IReadOnlyList{PublicIdentity}, SealOptions?)"/>
    Task<SealedMessage> SealAsync<T>(T message, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity sender, IReadOnlyList<PublicIdentity> recipients, SealOptions? options = null);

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

    /// <summary>
    /// Removes one recipient from a message sealed to several, looking the recipient up by fingerprint. The result
    /// still opens, with a valid signature, for every other recipient, but no longer for the removed one.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Only someone who can open the message knows which wrapped key belongs to whom, so <paramref name="opener"/>
    /// must be one of its remaining recipients (the one being removed is fine). The recipient list is decrypted but
    /// the sender's signature is not checked. When the app knows the order it sealed to, the keyless
    /// <see cref="SealedMessage.RemoveRecipient(ReadOnlyMemory{byte}, int)"/> does the same without an identity.
    /// </para>
    /// <para>
    /// This deletes data; it does not revoke access. Anyone who kept the earlier bytes, or the content, can still read it.
    /// </para>
    /// </remarks>
    /// <param name="sealedMessage">The sealed bytes.</param>
    /// <param name="opener">The identity of one of the message's remaining recipients.</param>
    /// <param name="fingerprint">The <see cref="PublicIdentity.Fingerprint"/> of the recipient to remove.</param>
    /// <returns>The sealed bytes without that recipient.</returns>
    /// <exception cref="ArgumentException">
    /// The message wasn't sealed to <paramref name="fingerprint"/>, that recipient was already removed, or it is the last one left.
    /// </exception>
    /// <exception cref="MessageAuthenticationException">
    /// <paramref name="opener"/> can't open the message, or its stanzas were moved so the recipient list doesn't line up.
    /// </exception>
    Task<byte[]> RemoveRecipientAsync(ReadOnlyMemory<byte> sealedMessage, PrivateIdentity opener, ReadOnlyMemory<byte> fingerprint);

    /// <summary>Discloses a sealed message to one third party. See <see cref="DiscloseAsync(ReadOnlyMemory{byte}, PrivateIdentity, IReadOnlyList{PublicIdentity}, SealOptions?)"/>.</summary>
    /// <param name="sealedMessage">The sealed message, as stored.</param>
    /// <param name="discloser">Your identity: one of the message's remaining recipients.</param>
    /// <param name="recipient">Who the disclosure is for, for example a moderator.</param>
    /// <param name="options">Padding, or <see cref="SealOptions.IncludeSender"/> to keep a copy of the disclosure you can open.</param>
    /// <returns>The disclosure package.</returns>
    Task<SealedDisclosure> DiscloseAsync(ReadOnlyMemory<byte> sealedMessage, PrivateIdentity discloser, PublicIdentity recipient, SealOptions? options = null);

    /// <summary>
    /// Discloses a sealed message you received to people who were not its recipients, for example a moderator
    /// handling a report, so they can read it and check that its sender really wrote it and sent it to you.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The package holds the message as its sender encrypted and signed it, plus that one message's content key,
    /// sealed to <paramref name="recipients"/> and signed by you. The message itself isn't changed, and its other
    /// recipients aren't told. Only this message is revealed: content keys are per message. Its attachments travel
    /// inside it, so the package's recipients can read those too.
    /// </para>
    /// <para>
    /// This is meant to be non-repudiable: the package's recipients can prove the sender signed the message, and that
    /// you disclosed it. The original sender's signature isn't checked here (that needs their identity); the
    /// package's recipients check it when they open it.
    /// </para>
    /// </remarks>
    /// <param name="sealedMessage">The sealed message, as stored.</param>
    /// <param name="discloser">Your identity: one of the message's remaining recipients.</param>
    /// <param name="recipients">Who the disclosure is for: 1 to 64 identities in your suite.</param>
    /// <param name="options">Padding, or <see cref="SealOptions.IncludeSender"/> to keep a copy of the disclosure you can open.</param>
    /// <returns>The disclosure package.</returns>
    /// <exception cref="MessageAuthenticationException"><paramref name="discloser"/> can't open the message.</exception>
    Task<SealedDisclosure> DiscloseAsync(ReadOnlyMemory<byte> sealedMessage, PrivateIdentity discloser, IReadOnlyList<PublicIdentity> recipients, SealOptions? options = null);

    /// <summary>
    /// Opens a disclosure package and verifies both signatures: the discloser's on the package, and the original
    /// sender's on the message. Also checks that the discloser was one of the message's recipients.
    /// </summary>
    /// <typeparam name="T">The disclosed message's type.</typeparam>
    /// <param name="package">The package's bytes (<see cref="SealedDisclosure.Data"/>).</param>
    /// <param name="serializer">Reads the disclosed message's content.</param>
    /// <param name="recipient">Your identity: one of the package's recipients.</param>
    /// <param name="senders">Finds both the discloser's and the original sender's identities by fingerprint.</param>
    /// <returns>The disclosed message, its sender and recipients, and the discloser.</returns>
    /// <exception cref="MessageAuthenticationException">
    /// The package or the message was changed, the key doesn't belong to the message, a signature doesn't verify, or
    /// the discloser wasn't one of the message's recipients.
    /// </exception>
    /// <exception cref="UnknownSenderException">The discloser or the original sender is not known.</exception>
    /// <exception cref="MessageFormatException">Not a disclosure package, or malformed.</exception>
    Task<OpenedDisclosure<T>> OpenDisclosureAsync<T>(ReadOnlyMemory<byte> package, IMessageSerializer<T> serializer, PrivateIdentity recipient, ISenderResolver senders);

    /// <summary>Opens a disclosure package from a known discloser about a message from a known sender.</summary>
    /// <typeparam name="T">The disclosed message's type.</typeparam>
    /// <param name="package">The package's bytes.</param>
    /// <param name="serializer">Reads the disclosed message's content.</param>
    /// <param name="recipient">Your identity: one of the package's recipients.</param>
    /// <param name="expectedDiscloser">The only discloser accepted; any other throws <see cref="UnknownSenderException"/>.</param>
    /// <param name="expectedSender">The only original sender accepted; any other throws <see cref="UnknownSenderException"/>.</param>
    /// <returns>The disclosed message, its sender and recipients, and the discloser.</returns>
    Task<OpenedDisclosure<T>> OpenDisclosureAsync<T>(
        ReadOnlyMemory<byte> package, IMessageSerializer<T> serializer, PrivateIdentity recipient, PublicIdentity expectedDiscloser, PublicIdentity expectedSender);

    /// <summary>Opens a disclosure package whose message is JSON.</summary>
    /// <typeparam name="T">The disclosed message's type.</typeparam>
    /// <param name="package">The package's bytes.</param>
    /// <param name="jsonTypeInfo">The source-generated JSON metadata for <typeparamref name="T"/>.</param>
    /// <param name="recipient">Your identity: one of the package's recipients.</param>
    /// <param name="senders">Finds both the discloser's and the original sender's identities by fingerprint.</param>
    /// <returns>The disclosed message, its sender and recipients, and the discloser.</returns>
    Task<OpenedDisclosure<T>> OpenDisclosureAsync<T>(ReadOnlyMemory<byte> package, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity recipient, ISenderResolver senders);

    /// <summary>Opens a disclosure package whose message is JSON, from a known discloser about a message from a known sender.</summary>
    /// <typeparam name="T">The disclosed message's type.</typeparam>
    /// <param name="package">The package's bytes.</param>
    /// <param name="jsonTypeInfo">The source-generated JSON metadata for <typeparamref name="T"/>.</param>
    /// <param name="recipient">Your identity: one of the package's recipients.</param>
    /// <param name="expectedDiscloser">The only discloser accepted.</param>
    /// <param name="expectedSender">The only original sender accepted.</param>
    /// <returns>The disclosed message, its sender and recipients, and the discloser.</returns>
    Task<OpenedDisclosure<T>> OpenDisclosureAsync<T>(
        ReadOnlyMemory<byte> package, JsonTypeInfo<T> jsonTypeInfo, PrivateIdentity recipient, PublicIdentity expectedDiscloser, PublicIdentity expectedSender);
}
