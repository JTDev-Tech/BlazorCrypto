using System.Buffers.Binary;
using BlazorCrypto.Messaging.Serialization;

namespace BlazorCrypto.Messaging.Internal;

/// <summary>
/// Building and parsing the byte layouts of section 6 of docs/messaging-design.md. Pure functions with no browser
/// calls, so they can be unit tested. All integers are big-endian.
/// </summary>
internal static class MessageFormat
{
    /// <summary>The version byte of messages and public identities.</summary>
    public const byte Version = 0x01;

    public const int FingerprintLength = 32;
    public const int MessageIdLength = 16;
    public const int SentAtLength = 8;
    public const int TagLength = 16;
    public const int KeyLength = 32;
    public const int IvLength = 12;
    public const int MaxAttachments = ushort.MaxValue;

    /// <summary>The most recipients one message can have.</summary>
    public const int MaxRecipients = 64;

    /// <summary>version, suite, flags and recipient count, before the ephemeral key.</summary>
    public const int HeaderPrefixLength = 4;

    /// <summary>One recipient's wrapped content key: AES-256-GCM of the 32-byte key, with its tag.</summary>
    public const int StanzaLength = KeyLength + TagLength;

    /// <summary>content length and attachment count: the body of an empty message.</summary>
    public const int MinBodyLength = 4 + 2;

    public const int MessageIdOffset = 0;
    public const int SentAtOffset = MessageIdOffset + MessageIdLength;
    public const int SenderFingerprintOffset = SentAtOffset + SentAtLength;
    public const int SignatureOffset = SenderFingerprintOffset + FingerprintLength;

    /// <summary>Where the recipient fingerprints start in the inner plaintext.</summary>
    public static int RecipientsOffset(CipherSuite suite) => SignatureOffset + suite.SignatureLength;

    // Unix milliseconds that DateTimeOffset can represent.
    private const long MinUnixTimeMilliseconds = -62_135_596_800_000;
    private const long MaxUnixTimeMilliseconds = 253_402_300_799_999;

    public static ReadOnlySpan<byte> FingerprintLabel => "BlazorCrypto.Messaging/v1/fingerprint"u8;

    public static ReadOnlySpan<byte> SafetyNumberLabel => "BlazorCrypto.Messaging/v1/safety-number"u8;

    public static ReadOnlySpan<byte> SealLabel => "BlazorCrypto.Messaging/v1/seal"u8;

    public static ReadOnlySpan<byte> SignLabel => "BlazorCrypto.Messaging/v1/sign"u8;

    public static int HeaderLength(CipherSuite suite) => HeaderPrefixLength + suite.AgreementKeyLength;

    /// <summary>Everything before the ciphertext: header, one stanza per recipient and the content IV.</summary>
    public static int EnvelopeLength(CipherSuite suite, int recipientCount) => HeaderLength(suite) + (recipientCount * StanzaLength) + IvLength;

    /// <summary>message id, sent at, sender fingerprint, signature and the recipient fingerprints.</summary>
    public static int InnerFixedLength(CipherSuite suite, int recipientCount) => RecipientsOffset(suite) + (recipientCount * FingerprintLength);

    /// <summary>The smallest possible sealed message of a suite with this many recipients.</summary>
    public static int MinMessageLength(CipherSuite suite, int recipientCount = 1) =>
        EnvelopeLength(suite, recipientCount) + InnerFixedLength(suite, recipientCount) + MinBodyLength + TagLength;

    public static byte[] BuildHeader(CipherSuite suite, int recipientCount, ReadOnlySpan<byte> ephemeralPublicKey)
    {
        if (ephemeralPublicKey.Length != suite.AgreementKeyLength)
        {
            throw new SecureMessagingException($"The ephemeral public key is {ephemeralPublicKey.Length} bytes; suite {suite.Name} needs {suite.AgreementKeyLength}.");
        }

        if (recipientCount is < 1 or > MaxRecipients)
        {
            throw new SecureMessagingException($"A message has 1 to {MaxRecipients} recipients, not {recipientCount}.");
        }

        byte[] header = new byte[HeaderLength(suite)];
        header[0] = Version;
        header[1] = suite.Id;
        header[2] = 0; // flags
        header[3] = (byte)recipientCount;
        ephemeralPublicKey.CopyTo(header.AsSpan(HeaderPrefixLength));
        return header;
    }

    /// <summary>Reads and checks the header at the start of a sealed message.</summary>
    /// <exception cref="MessageFormatException">Unknown version, non-zero flags, a bad recipient count or too short.</exception>
    /// <exception cref="UnsupportedSuiteException">Unknown suite.</exception>
    public static (CipherSuite Suite, int RecipientCount) ParseHeader(ReadOnlySpan<byte> message)
    {
        if (message.Length < HeaderPrefixLength)
        {
            throw new MessageFormatException("The message is too short.");
        }

        if (message[0] != Version)
        {
            throw new MessageFormatException($"Unknown message version 0x{message[0]:x2}.");
        }

        CipherSuite suite = CipherSuite.FromId(message[1]);
        if (message[2] != 0)
        {
            throw new MessageFormatException($"Unknown message flags 0x{message[2]:x2}.");
        }

        int recipientCount = message[3];
        if (recipientCount is < 1 or > MaxRecipients)
        {
            throw new MessageFormatException($"The message has {recipientCount} recipients; it must have 1 to {MaxRecipients}.");
        }

        if (message.Length < MinMessageLength(suite, recipientCount))
        {
            throw new MessageFormatException("The message is too short.");
        }

        return (suite, recipientCount);
    }

    public static byte[] HkdfSalt(ReadOnlySpan<byte> ephemeralPublicKey, ReadOnlySpan<byte> recipientAgreementKey) =>
        [.. ephemeralPublicKey, .. recipientAgreementKey];

    public static byte[] HkdfInfo(CipherSuite suite) => [.. SealLabel, suite.Id];

    /// <summary>The length of the body for this content and these attachments.</summary>
    public static long BodyLength(int contentLength, AttachmentCollection attachments)
    {
        long length = MinBodyLength + (long)contentLength;
        foreach (ReadOnlyMemory<byte> attachment in attachments)
        {
            length += 4 + (long)attachment.Length;
        }

        return length;
    }

    /// <summary>Writes <c>content length || content || attachment count || { length || bytes }*</c>.</summary>
    public static void WriteBody(Span<byte> destination, ReadOnlySpan<byte> content, AttachmentCollection attachments)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, (uint)content.Length);
        int position = 4;
        content.CopyTo(destination[position..]);
        position += content.Length;
        BinaryPrimitives.WriteUInt16BigEndian(destination[position..], (ushort)attachments.Count);
        position += 2;
        foreach (ReadOnlyMemory<byte> attachment in attachments)
        {
            BinaryPrimitives.WriteUInt32BigEndian(destination[position..], (uint)attachment.Length);
            position += 4;
            attachment.Span.CopyTo(destination[position..]);
            position += attachment.Length;
        }

        if (position != destination.Length)
        {
            throw new InvalidOperationException("The body length does not match its contents.");
        }
    }

    /// <summary>
    /// Writes the message id, sent-at time and sender fingerprint at the start of the inner plaintext, and the
    /// recipient fingerprints after the signature.
    /// </summary>
    public static void WriteInnerFields(
        Span<byte> inner,
        CipherSuite suite,
        ReadOnlySpan<byte> messageId,
        long sentAt,
        ReadOnlySpan<byte> senderFingerprint,
        ReadOnlySpan<byte> recipientFingerprints)
    {
        messageId.CopyTo(inner.Slice(MessageIdOffset, MessageIdLength));
        BinaryPrimitives.WriteInt64BigEndian(inner.Slice(SentAtOffset, SentAtLength), sentAt);
        senderFingerprint.CopyTo(inner.Slice(SenderFingerprintOffset, FingerprintLength));
        recipientFingerprints.CopyTo(inner[RecipientsOffset(suite)..]);
    }

    /// <summary>
    /// <c>"BlazorCrypto.Messaging/v1/sign" || envelope || recipient fingerprints || sender fingerprint || message id || sent at || SHA-256(body)</c>,
    /// where the envelope is the header, the stanzas and the content IV.
    /// </summary>
    public static byte[] BuildSignedData(
        ReadOnlySpan<byte> envelope,
        ReadOnlySpan<byte> recipientFingerprints,
        ReadOnlySpan<byte> senderFingerprint,
        ReadOnlySpan<byte> messageId,
        long sentAt,
        ReadOnlySpan<byte> bodyHash)
    {
        Span<byte> sentAtBytes = stackalloc byte[SentAtLength];
        BinaryPrimitives.WriteInt64BigEndian(sentAtBytes, sentAt);
        return [.. SignLabel, .. envelope, .. recipientFingerprints, .. senderFingerprint, .. messageId, .. sentAtBytes, .. bodyHash];
    }

    /// <summary>Parses the decrypted inner plaintext. Does not verify the signature.</summary>
    /// <exception cref="MessageFormatException">
    /// The plaintext is truncated or malformed, a recipient is listed twice, or the padding is not all zero.
    /// </exception>
    public static InnerMessage ParseInner(ReadOnlyMemory<byte> inner, CipherSuite suite, int recipientCount)
    {
        int fixedLength = InnerFixedLength(suite, recipientCount);
        ReadOnlySpan<byte> span = inner.Span;
        if (span.Length < fixedLength + MinBodyLength)
        {
            throw new MessageFormatException("The message is too short.");
        }

        long sentAt = BinaryPrimitives.ReadInt64BigEndian(span.Slice(SentAtOffset, SentAtLength));
        if (sentAt is < MinUnixTimeMilliseconds or > MaxUnixTimeMilliseconds)
        {
            throw new MessageFormatException("The message's sent-at time is out of range.");
        }

        int position = fixedLength;
        uint contentLength = BinaryPrimitives.ReadUInt32BigEndian(span[position..]);
        position += 4;
        if (contentLength > (uint)(span.Length - position - 2))
        {
            throw new MessageFormatException("The message content length is larger than the message.");
        }

        ReadOnlyMemory<byte> content = inner.Slice(position, (int)contentLength);
        position += (int)contentLength;

        int attachmentCount = BinaryPrimitives.ReadUInt16BigEndian(span[position..]);
        position += 2;
        var attachments = new ReadOnlyMemory<byte>[attachmentCount];
        for (int i = 0; i < attachmentCount; i++)
        {
            if (span.Length - position < 4)
            {
                throw new MessageFormatException("The message's attachments are truncated.");
            }

            uint length = BinaryPrimitives.ReadUInt32BigEndian(span[position..]);
            position += 4;
            if (length > (uint)(span.Length - position))
            {
                throw new MessageFormatException("An attachment length is larger than the message.");
            }

            attachments[i] = inner.Slice(position, (int)length);
            position += (int)length;
        }

        if (span[position..].ContainsAnyExcept((byte)0))
        {
            throw new MessageFormatException("The message padding is not all zero.");
        }

        int recipientsOffset = RecipientsOffset(suite);
        var recipients = new ReadOnlyMemory<byte>[recipientCount];
        for (int i = 0; i < recipientCount; i++)
        {
            recipients[i] = inner.Slice(recipientsOffset + (i * FingerprintLength), FingerprintLength);
            for (int j = 0; j < i; j++)
            {
                if (recipients[j].Span.SequenceEqual(recipients[i].Span))
                {
                    throw new MessageFormatException("The message lists a recipient twice.");
                }
            }
        }

        return new InnerMessage(
            inner.Slice(MessageIdOffset, MessageIdLength),
            sentAt,
            inner.Slice(SenderFingerprintOffset, FingerprintLength),
            inner.Slice(SignatureOffset, suite.SignatureLength),
            inner.Slice(recipientsOffset, recipientCount * FingerprintLength),
            recipients,
            inner[fixedLength..position],
            content,
            attachments);
    }

    /// <summary>The Padmé padded length of <paramref name="length"/> (https://lbarman.ch/blog/padme/).</summary>
    public static long PadmeLength(long length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        if (length < 2)
        {
            return length;
        }

        int e = 63 - (int)ulong.LeadingZeroCount((ulong)length); // floor(log2 length)
        int s = 32 - (int)uint.LeadingZeroCount((uint)e);          // floor(log2 e) + 1
        int lastBits = e - s;
        long mask = (1L << lastBits) - 1;
        return (length + mask) & ~mask;
    }
}

/// <summary>The fields of a decrypted inner plaintext. Every member is a slice of the plaintext.</summary>
internal sealed record InnerMessage(
    ReadOnlyMemory<byte> MessageId,
    long SentAt,
    ReadOnlyMemory<byte> SenderFingerprint,
    ReadOnlyMemory<byte> Signature,
    ReadOnlyMemory<byte> RecipientFingerprintBytes,
    IReadOnlyList<ReadOnlyMemory<byte>> RecipientFingerprints,
    ReadOnlyMemory<byte> Body,
    ReadOnlyMemory<byte> Content,
    IReadOnlyList<ReadOnlyMemory<byte>> Attachments);
