namespace BlazorCrypto.Messaging;

/// <summary>An encrypted, signed message, ready to send or store.</summary>
public sealed class SealedMessage
{
    internal SealedMessage(ReadOnlyMemory<byte> data, Guid messageId, CipherSuite suite)
    {
        Data = data;
        MessageId = messageId;
        Suite = suite;
    }

    /// <summary>The bytes to send to the recipient.</summary>
    public ReadOnlyMemory<byte> Data { get; }

    /// <summary>The random message ID, which the recipient also sees. Useful for deduplication.</summary>
    public Guid MessageId { get; }

    /// <summary>The cipher suite the message was sealed with.</summary>
    public CipherSuite Suite { get; }

    /// <summary>The base64url encoding of <see cref="Data"/>.</summary>
    public string ToBase64Url() => System.Buffers.Text.Base64Url.EncodeToString(Data.Span);
}

/// <summary>A message that was opened and verified.</summary>
/// <typeparam name="T">The message type.</typeparam>
/// <param name="Message">The message.</param>
/// <param name="Sender">The sender, whose signature was verified.</param>
/// <param name="MessageId">The sender's random message ID. Not checked for replays; see <see cref="ISecureMessenger"/>.</param>
/// <param name="SentAt">When the sender says the message was sealed. Signed, but set by the sender's clock.</param>
/// <param name="RecipientFingerprints">
/// The <see cref="PublicIdentity.Fingerprint"/> of every recipient, in the sender's order, yours included. Signed by
/// the sender; the server that carried the message only sees how many there are.
/// </param>
public sealed record OpenedMessage<T>(T Message, PublicIdentity Sender, Guid MessageId, DateTimeOffset SentAt, IReadOnlyList<ReadOnlyMemory<byte>> RecipientFingerprints);
