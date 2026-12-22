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

    /// <summary>Flags of an ordinary message.</summary>
    public const byte NoFlags = 0x00;

    /// <summary>Flag bit of the key message inside a disclosure package (section 6.8). The message's kind.</summary>
    public const byte DisclosureFlag = 0x01;

    /// <summary>Flag bit of a message whose stanzas each start with a recipient hint (section 6.2.1).</summary>
    public const byte HintsFlag = 0x02;

    /// <summary>Every flag bit v1 knows; the others must be zero.</summary>
    public const byte KnownFlags = DisclosureFlag | HintsFlag;

    /// <summary>The recipient hint before each stanza of a hinted message.</summary>
    public const int HintLength = 4;

    /// <summary>The key-agreement output: key-encryption key, its IV and the recipient hint.</summary>
    public const int KeyDerivationLength = KeyLength + IvLength + HintLength;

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

    public static ReadOnlySpan<byte> NextKeysLabel => "BlazorCrypto.Messaging/v1/next-keys"u8;

    public static ReadOnlySpan<byte> RotationLabel => "BlazorCrypto.Messaging/v1/rotation"u8;

    public static int HeaderLength(CipherSuite suite) => HeaderPrefixLength + suite.AgreementKeyLength;

    /// <summary>The presence mask: one bit per recipient the message was sealed to, rounded up to whole bytes.</summary>
    public static int MaskLength(int recipientCount) => (recipientCount + 7) / 8;

    /// <summary>Everything before the ciphertext: header, presence mask, the stanzas still present and the content IV.</summary>
    public static int EnvelopeLength(CipherSuite suite, int recipientCount, int presentCount, byte flags = NoFlags) =>
        HeaderLength(suite) + MaskLength(recipientCount) + (presentCount * StanzaSize(flags)) + IvLength;

    /// <summary>The bytes each present recipient takes in the envelope: the stanza, with its hint if the message has hints.</summary>
    public static int StanzaSize(byte flags) => ((flags & HintsFlag) != 0 ? HintLength : 0) + StanzaLength;

    /// <summary>A stanza's associated data: <c>header</c>, then the stanza's hint if the message has hints.</summary>
    public static byte[] StanzaAad(ReadOnlySpan<byte> header, ReadOnlySpan<byte> hint) => [.. header, .. hint];

    /// <summary>The envelope of a message with every recipient still present.</summary>
    public static int EnvelopeLength(CipherSuite suite, int recipientCount) => EnvelopeLength(suite, recipientCount, recipientCount);

    /// <summary>message id, sent at, sender fingerprint, signature and the recipient fingerprints.</summary>
    public static int InnerFixedLength(CipherSuite suite, int recipientCount) => RecipientsOffset(suite) + (recipientCount * FingerprintLength);

    /// <summary>The smallest possible sealed message of a suite with this many recipients.</summary>
    public static int MinMessageLength(CipherSuite suite, int recipientCount = 1) => MinMessageLength(suite, recipientCount, recipientCount);

    /// <summary>The smallest possible sealed message with <paramref name="presentCount"/> of its recipients still present.</summary>
    public static int MinMessageLength(CipherSuite suite, int recipientCount, int presentCount, byte flags = NoFlags) =>
        EnvelopeLength(suite, recipientCount, presentCount, flags) + InnerFixedLength(suite, recipientCount) + MinBodyLength + TagLength;

    public static byte[] BuildHeader(CipherSuite suite, int recipientCount, ReadOnlySpan<byte> ephemeralPublicKey, byte flags = NoFlags)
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
        header[2] = flags;
        header[3] = (byte)recipientCount;
        ephemeralPublicKey.CopyTo(header.AsSpan(HeaderPrefixLength));
        return header;
    }

    /// <summary>Checks the version, suite, flags and recipient count at the start of a message or disclosed original.</summary>
    /// <param name="message">The message.</param>
    /// <param name="expectedKind"><see cref="NoFlags"/> for an ordinary message, <see cref="DisclosureFlag"/> for a key message.</param>
    private static (CipherSuite Suite, int RecipientCount, byte Flags) ParseHeaderPrefix(ReadOnlySpan<byte> message, byte expectedKind)
    {
        if (message.Length < HeaderPrefixLength)
        {
            throw new MessageFormatException("The message is too short.");
        }

        if (message[0] != Version)
        {
            throw new MessageFormatException(message[0] == DisclosureFormat.PackageMarker
                ? "This is a disclosure package: open it with OpenDisclosureAsync."
                : $"Unknown message version 0x{message[0]:x2}.");
        }

        CipherSuite suite = CipherSuite.FromId(message[1]);
        byte flags = message[2];
        if ((flags & ~KnownFlags) != 0)
        {
            throw new MessageFormatException($"Unknown message flags 0x{flags:x2}.");
        }

        if ((flags & DisclosureFlag) != expectedKind)
        {
            throw new MessageFormatException(expectedKind == NoFlags
                ? "This is the key message of a disclosure package, not an ordinary message."
                : "This is an ordinary message, not the key message of a disclosure package.");
        }

        int recipientCount = message[3];
        if (recipientCount is < 1 or > MaxRecipients)
        {
            throw new MessageFormatException($"The message has {recipientCount} recipients; it must have 1 to {MaxRecipients}.");
        }

        return (suite, recipientCount, flags);
    }

    /// <summary>
    /// The part of a sealed message that a disclosure carries (section 6.8): <c>header || content IV || ciphertext</c>,
    /// without the presence mask and stanzas, which only the recipients' own keys can use.
    /// </summary>
    public static byte[] ExtractOriginal(ReadOnlySpan<byte> message)
    {
        Envelope envelope = ParseEnvelope(message);
        return [.. message[..envelope.HeaderLength], .. message[envelope.IvOffset..]];
    }

    /// <summary>Reads and checks a disclosed original: <c>header || content IV || ciphertext</c>.</summary>
    /// <returns>The suite, the recipient count, and the header length (the IV follows it).</returns>
    public static (CipherSuite Suite, int RecipientCount, int HeaderLength) ParseOriginal(ReadOnlySpan<byte> original)
    {
        (CipherSuite suite, int recipientCount, _) = ParseHeaderPrefix(original, NoFlags);
        int headerLength = HeaderLength(suite);
        if (original.Length < headerLength + IvLength + InnerFixedLength(suite, recipientCount) + MinBodyLength + TagLength)
        {
            throw new MessageFormatException("The disclosed message is too short.");
        }

        return (suite, recipientCount, headerLength);
    }

    /// <summary>A presence mask with the first <paramref name="recipientCount"/> bits set.</summary>
    public static byte[] BuildMask(int recipientCount)
    {
        byte[] mask = new byte[MaskLength(recipientCount)];
        for (int i = 0; i < recipientCount; i++)
        {
            mask[i / 8] |= (byte)(1 << (i % 8));
        }

        return mask;
    }

    /// <summary>Reads and checks the header and presence mask at the start of a sealed message.</summary>
    /// <exception cref="MessageFormatException">
    /// Unknown version, unknown flags or another kind of message, a bad recipient count, a bad presence mask or too short.
    /// </exception>
    /// <exception cref="UnsupportedSuiteException">Unknown suite.</exception>
    public static Envelope ParseEnvelope(ReadOnlySpan<byte> message, byte expectedKind = NoFlags)
    {
        (CipherSuite suite, int recipientCount, byte flags) = ParseHeaderPrefix(message, expectedKind);
        int headerLength = HeaderLength(suite);
        int maskLength = MaskLength(recipientCount);
        if (message.Length < headerLength + maskLength)
        {
            throw new MessageFormatException("The message is too short.");
        }

        ReadOnlySpan<byte> mask = message.Slice(headerLength, maskLength);
        var present = new List<int>(recipientCount);
        for (int i = 0; i < maskLength * 8; i++)
        {
            if ((mask[i / 8] & (1 << (i % 8))) == 0)
            {
                continue;
            }

            if (i >= recipientCount)
            {
                throw new MessageFormatException("The presence mask marks a recipient the message doesn't have.");
            }

            present.Add(i);
        }

        if (present.Count == 0)
        {
            throw new MessageFormatException("Every recipient has been removed from the message.");
        }

        if (message.Length < MinMessageLength(suite, recipientCount, present.Count, flags))
        {
            throw new MessageFormatException("The message is too short.");
        }

        return new Envelope(suite, recipientCount, [.. present], flags);
    }

    /// <summary>
    /// Removes the stanza of the recipient at <paramref name="index"/> (in the order the message was sealed to) and
    /// clears its bit in the presence mask. Needs no keys: the stanzas and the mask are not signed (section 6.5).
    /// </summary>
    public static byte[] RemoveRecipient(ReadOnlySpan<byte> message, int index)
    {
        Envelope envelope = ParseEnvelope(message);
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        if (index >= envelope.RecipientCount)
        {
            throw new ArgumentOutOfRangeException(nameof(index), index, $"The message has {envelope.RecipientCount} recipients.");
        }

        int position = Array.IndexOf(envelope.PresentIndices, index);
        if (position < 0)
        {
            throw new ArgumentException($"The recipient at {index} has already been removed.", nameof(index));
        }

        if (envelope.PresentIndices.Length == 1)
        {
            throw new ArgumentException("This is the message's only remaining recipient: delete the message instead.", nameof(index));
        }

        int stanzaOffset = envelope.StanzaOffset(position);
        byte[] result = [.. message[..stanzaOffset], .. message[(stanzaOffset + envelope.StanzaSize)..]];
        result[envelope.HeaderLength + (index / 8)] &= (byte)~(1 << (index % 8));
        return result;
    }

    /// <summary>The content's associated data: <c>header || content IV</c>. Leaves out the mask and stanzas, like the signature.</summary>
    public static byte[] ContentAad(ReadOnlySpan<byte> header, ReadOnlySpan<byte> contentIv) => [.. header, .. contentIv];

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
    /// <c>"BlazorCrypto.Messaging/v1/sign" || header || content IV || recipient fingerprints || sender fingerprint || message id || sent at || SHA-256(body)</c>.
    /// The presence mask and stanzas are left out, so a recipient's stanza can be removed (section 6.5).
    /// </summary>
    public static byte[] BuildSignedData(
        ReadOnlySpan<byte> header,
        ReadOnlySpan<byte> contentIv,
        ReadOnlySpan<byte> recipientFingerprints,
        ReadOnlySpan<byte> senderFingerprint,
        ReadOnlySpan<byte> messageId,
        long sentAt,
        ReadOnlySpan<byte> bodyHash)
    {
        Span<byte> sentAtBytes = stackalloc byte[SentAtLength];
        BinaryPrimitives.WriteInt64BigEndian(sentAtBytes, sentAt);
        return [.. SignLabel, .. header, .. contentIv, .. recipientFingerprints, .. senderFingerprint, .. messageId, .. sentAtBytes, .. bodyHash];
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

/// <summary>The parsed start of a sealed message (section 6.1).</summary>
/// <param name="Suite">The cipher suite.</param>
/// <param name="RecipientCount">How many recipients the message was sealed to, removed ones included.</param>
/// <param name="PresentIndices">The indexes, in sealing order, of the recipients whose stanzas are still present.</param>
/// <param name="Flags">The header's flags.</param>
internal sealed record Envelope(CipherSuite Suite, int RecipientCount, int[] PresentIndices, byte Flags = MessageFormat.NoFlags)
{
    public int HeaderLength => MessageFormat.HeaderLength(Suite);

    /// <summary>Whether each stanza starts with a recipient hint.</summary>
    public bool HasHints => (Flags & MessageFormat.HintsFlag) != 0;

    /// <summary>The bytes each present recipient takes: hint (if any) and stanza.</summary>
    public int StanzaSize => MessageFormat.StanzaSize(Flags);

    public int Length => MessageFormat.EnvelopeLength(Suite, RecipientCount, PresentIndices.Length, Flags);

    /// <summary>Where the content IV starts.</summary>
    public int IvOffset => Length - MessageFormat.IvLength;

    /// <summary>Where the stanza at <paramref name="position"/> among the present ones starts.</summary>
    public int StanzaOffset(int position) => HeaderLength + MessageFormat.MaskLength(RecipientCount) + (position * StanzaSize);
}
