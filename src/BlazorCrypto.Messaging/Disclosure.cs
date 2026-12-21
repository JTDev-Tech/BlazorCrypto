namespace BlazorCrypto.Messaging;

/// <summary>
/// A sealed message disclosed by one of its recipients to someone else, such as a moderator, who can check that
/// its sender really wrote it and sent it to the discloser. Made by
/// <see cref="ISecureMessenger.DiscloseAsync(ReadOnlyMemory{byte}, PrivateIdentity, IReadOnlyList{PublicIdentity}, SealOptions?)"/>.
/// </summary>
public sealed class SealedDisclosure
{
    internal SealedDisclosure(ReadOnlyMemory<byte> data, Guid disclosureId, Guid messageId, CipherSuite suite)
    {
        Data = data;
        DisclosureId = disclosureId;
        MessageId = messageId;
        Suite = suite;
    }

    /// <summary>The package to send to its recipients.</summary>
    public ReadOnlyMemory<byte> Data { get; }

    /// <summary>The random ID of this disclosure, which its recipients also see.</summary>
    public Guid DisclosureId { get; }

    /// <summary>The <see cref="SealedMessage.MessageId"/> of the disclosed message.</summary>
    public Guid MessageId { get; }

    /// <summary>The cipher suite of the disclosure and the disclosed message.</summary>
    public CipherSuite Suite { get; }

    /// <summary>The base64url encoding of <see cref="Data"/>.</summary>
    public string ToBase64Url() => System.Buffers.Text.Base64Url.EncodeToString(Data.Span);
}

/// <summary>A disclosed message that was opened, with both signatures verified.</summary>
/// <typeparam name="T">The message type.</typeparam>
/// <param name="Message">The disclosed message.</param>
/// <param name="Sender">The disclosed message's original sender, whose signature was verified.</param>
/// <param name="MessageId">The disclosed message's ID.</param>
/// <param name="SentAt">When the original sender says the message was sealed.</param>
/// <param name="RecipientFingerprints">
/// The fingerprints of the disclosed message's recipients, in the sender's order, as the sender signed them. The
/// discloser is always one of them.
/// </param>
/// <param name="Discloser">The recipient who disclosed the message, whose signature on the disclosure was verified.</param>
/// <param name="DisclosureId">The disclosure's own ID.</param>
/// <param name="DisclosedAt">When the discloser says they disclosed it.</param>
public sealed record OpenedDisclosure<T>(
    T Message,
    PublicIdentity Sender,
    Guid MessageId,
    DateTimeOffset SentAt,
    IReadOnlyList<ReadOnlyMemory<byte>> RecipientFingerprints,
    PublicIdentity Discloser,
    Guid DisclosureId,
    DateTimeOffset DisclosedAt);
