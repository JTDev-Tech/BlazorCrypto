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

    /// <summary>This message without the recipient at <paramref name="index"/>. See <see cref="RemoveRecipient(ReadOnlyMemory{byte}, int)"/>.</summary>
    /// <param name="index">The recipient's position in the list the message was sealed to.</param>
    /// <returns>A new <see cref="SealedMessage"/> with the same ID and suite.</returns>
    public SealedMessage WithoutRecipient(int index) => new(RemoveRecipient(Data, index), MessageId, Suite);

    /// <summary>
    /// Removes the recipient at <paramref name="index"/> from sealed bytes. Needs no keys, so a server can do it. The
    /// result still opens, with a valid signature, for every other recipient, but no longer for the removed one.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <paramref name="index"/> is the recipient's position in the list passed to
    /// <see cref="ISecureMessenger.SealAsync{T}(T, Serialization.IMessageSerializer{T}, PrivateIdentity, IReadOnlyList{PublicIdentity}, SealOptions?)"/>,
    /// with the sender last if <see cref="SealOptions.IncludeSender"/> added them. The message doesn't say who is at
    /// which position (only its recipients can read that), so the app records the order, or uses
    /// <see cref="ISecureMessenger.RemoveRecipientAsync"/> with an identity that can open the message.
    /// Removing the wrong position can't make the message unsafe; it only removes the wrong recipient.
    /// </para>
    /// <para>
    /// This deletes data; it does not revoke access. Anyone who kept the earlier bytes, or the content, can still read it.
    /// </para>
    /// </remarks>
    /// <param name="sealedMessage">The sealed bytes.</param>
    /// <param name="index">The recipient's position in the list the message was sealed to.</param>
    /// <returns>The sealed bytes without that recipient.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="index"/> is negative or not below the recipient count.</exception>
    /// <exception cref="ArgumentException">That recipient was already removed, or it is the last one left.</exception>
    /// <exception cref="MessageFormatException">The bytes are not a sealed message.</exception>
    public static byte[] RemoveRecipient(ReadOnlyMemory<byte> sealedMessage, int index) =>
        Internal.MessageFormat.RemoveRecipient(sealedMessage.Span, index);

    /// <summary>
    /// For each recipient the message was sealed to, in that order, whether it can still open the message. Reads
    /// only the unencrypted start of the message, so it needs no keys.
    /// </summary>
    /// <param name="sealedMessage">The sealed bytes.</param>
    /// <returns><see langword="false"/> at the positions of removed recipients.</returns>
    /// <exception cref="MessageFormatException">The bytes are not a sealed message.</exception>
    public static IReadOnlyList<bool> GetRecipientPresence(ReadOnlyMemory<byte> sealedMessage)
    {
        Internal.Envelope envelope = Internal.MessageFormat.ParseEnvelope(sealedMessage.Span);
        bool[] present = new bool[envelope.RecipientCount];
        foreach (int index in envelope.PresentIndices)
        {
            present[index] = true;
        }

        return present;
    }
}

/// <summary>A message that was opened and verified.</summary>
/// <typeparam name="T">The message type.</typeparam>
/// <param name="Message">The message.</param>
/// <param name="Sender">The sender, whose signature was verified.</param>
/// <param name="MessageId">The sender's random message ID. Not checked for replays; see <see cref="ISecureMessenger"/>.</param>
/// <param name="SentAt">When the sender says the message was sealed. Signed, but set by the sender's clock.</param>
/// <param name="RecipientFingerprints">
/// The <see cref="PublicIdentity.Fingerprint"/> of every recipient, in the sender's order, yours included. Signed by
/// the sender; the server that carried the message only sees how many there are. It lists recipients as sealed, so
/// it still includes any removed later (see <see cref="SealedMessage.GetRecipientPresence"/>).
/// </param>
public sealed record OpenedMessage<T>(T Message, PublicIdentity Sender, Guid MessageId, DateTimeOffset SentAt, IReadOnlyList<ReadOnlyMemory<byte>> RecipientFingerprints);
