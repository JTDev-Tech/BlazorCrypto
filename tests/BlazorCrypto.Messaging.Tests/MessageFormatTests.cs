using System.Buffers.Binary;
using BlazorCrypto.Messaging.Internal;
using BlazorCrypto.Messaging.Serialization;

namespace BlazorCrypto.Messaging.Tests;

public class MessageFormatTests
{
    private static readonly CipherSuite Suite = CipherSuite.X25519Ed25519;

    [Fact]
    public void Lengths_MatchTheDesign()
    {
        Assert.Equal(36, MessageFormat.HeaderLength(Suite));
        Assert.Equal(48, MessageFormat.StanzaLength);
        Assert.Equal(1, MessageFormat.MaskLength(1));
        Assert.Equal(1, MessageFormat.MaskLength(8));
        Assert.Equal(2, MessageFormat.MaskLength(9));
        Assert.Equal(8, MessageFormat.MaskLength(64));

        // One recipient: 36 header + 1 mask + 48 stanza + 12 IV, then 120 fixed + 32 fingerprint, 6 framing and
        // 16 tag = 271 bytes of overhead (section 6.7). Each further recipient adds a stanza and a fingerprint: 80
        // bytes (plus a mask byte every 8 recipients). A removed recipient's stanza is gone: 48 bytes less.
        Assert.Equal(97, MessageFormat.EnvelopeLength(Suite, 1));
        Assert.Equal(152, MessageFormat.InnerFixedLength(Suite, 1));
        Assert.Equal(271, MessageFormat.MinMessageLength(Suite));
        Assert.Equal(351, MessageFormat.MinMessageLength(Suite, 2));
        Assert.Equal(303, MessageFormat.MinMessageLength(Suite, 2, 1));
        Assert.Equal(304, MessageFormat.MinMessageLength(CipherSuite.P256));
    }

    [Fact]
    public void Header_RoundTrips()
    {
        byte[] header = MessageFormat.BuildHeader(Suite, 2, TestIdentities.Sequence(1, 32));
        Assert.Equal([0x01, 0x01, 0x00, 0x02, .. TestIdentities.Sequence(1, 32)], header);
        Assert.Equal([0x03], MessageFormat.BuildMask(2));
        Assert.Equal([0xff, 0x01], MessageFormat.BuildMask(9));

        Envelope envelope = MessageFormat.ParseEnvelope([.. header, 0x03, .. new byte[351 - 37]]);
        Assert.Equal(Suite, envelope.Suite);
        Assert.Equal(2, envelope.RecipientCount);
        Assert.Equal([0, 1], envelope.PresentIndices);
        Assert.Equal(37, envelope.StanzaOffset(0));
        Assert.Equal(85, envelope.StanzaOffset(1));
        Assert.Equal(133, envelope.IvOffset);
        Assert.Equal(145, envelope.Length);
    }

    [Theory]
    [InlineData(31, 1)]
    [InlineData(32, 0)]
    [InlineData(32, 65)]
    public void BuildHeader_RejectsBadArguments(int keyLength, int recipients) =>
        Assert.Throws<SecureMessagingException>(() => MessageFormat.BuildHeader(Suite, recipients, new byte[keyLength]));

    [Fact]
    public void ParseEnvelope_RejectsBadInput()
    {
        byte[] message = [0x01, 0x01, 0x00, 0x01, .. new byte[32], 0x01, .. new byte[234]];
        Assert.Equal(271, message.Length);
        Assert.Equal([0], MessageFormat.ParseEnvelope(message).PresentIndices);

        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(message.AsSpan(0, 3)));
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(message.AsSpan(0, 36)));
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(message.AsSpan(0, 270)));
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(With(message, 0, 0x02)));
        Assert.Throws<UnsupportedSuiteException>(() => MessageFormat.ParseEnvelope(With(message, 1, 0x09)));
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(With(message, 2, 0x01)));
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(With(message, 3, 0)));
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(With(message, 3, 65)));

        // The mask: no recipient left, or a bit past the recipient count.
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(With(message, 36, 0x00)));
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(With(message, 36, 0x03)));

        // Two recipients need 80 more bytes; with only the second still present, 32 more.
        byte[] two = With(message, 3, 2);
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(two));
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(With(two, 36, 0x03)));
        Assert.Equal([0, 1], MessageFormat.ParseEnvelope([.. With(two, 36, 0x03), .. new byte[80]]).PresentIndices);
        Assert.Equal([1], MessageFormat.ParseEnvelope([.. With(two, 36, 0x02), .. new byte[32]]).PresentIndices);
    }

    [Fact]
    public void RemoveRecipient_DropsTheStanzaAndClearsItsBit()
    {
        // Three recipients; stanza i is filled with byte 0xa0 + i, the IV and ciphertext with 0xee.
        byte[] header = MessageFormat.BuildHeader(Suite, 3, TestIdentities.Sequence(1, 32));
        byte[] rest = [.. Enumerable.Repeat((byte)0xee, 12 + 120 + (3 * 32) + 6 + 16)];
        byte[] message = [.. header, 0x07, .. Stanza(0), .. Stanza(1), .. Stanza(2), .. rest];

        byte[] withoutMiddle = MessageFormat.RemoveRecipient(message, 1);
        Assert.Equal([.. header, 0x05, .. Stanza(0), .. Stanza(2), .. rest], withoutMiddle);
        Assert.Equal([true, false, true], SealedMessage.GetRecipientPresence(withoutMiddle));

        byte[] onlyLast = MessageFormat.RemoveRecipient(withoutMiddle, 0);
        Assert.Equal([.. header, 0x04, .. Stanza(2), .. rest], onlyLast);
        Assert.Equal([2], MessageFormat.ParseEnvelope(onlyLast).PresentIndices);

        Assert.Throws<ArgumentException>(() => MessageFormat.RemoveRecipient(withoutMiddle, 1));
        Assert.Throws<ArgumentException>(() => MessageFormat.RemoveRecipient(onlyLast, 2));
        Assert.Throws<ArgumentOutOfRangeException>(() => MessageFormat.RemoveRecipient(message, 3));
        Assert.Throws<ArgumentOutOfRangeException>(() => MessageFormat.RemoveRecipient(message, -1));
        Assert.Throws<MessageFormatException>(() => MessageFormat.RemoveRecipient(message.AsSpan(0, 100), 0));

        static byte[] Stanza(int i) => [.. Enumerable.Repeat((byte)(0xa0 + i), MessageFormat.StanzaLength)];
    }

    [Fact]
    public void RemoveRecipient_UsesTheSecondMaskByteFromTheNinthRecipient()
    {
        byte[] header = MessageFormat.BuildHeader(Suite, 9, TestIdentities.Sequence(1, 32));
        byte[] message = [.. header, 0xff, 0x01, .. new byte[(9 * 48) + 12 + 120 + (9 * 32) + 6 + 16]];
        byte[] removed = MessageFormat.RemoveRecipient(message, 8);
        Assert.Equal([0xff, 0x00], removed.AsSpan(36, 2).ToArray());
        Assert.Equal(message.Length - 48, removed.Length);
        Assert.Equal([0, 1, 2, 3, 4, 5, 6, 7], MessageFormat.ParseEnvelope(removed).PresentIndices);
    }

    [Fact]
    public void Hints_AddFourBytesPerStanza()
    {
        Assert.Equal(0x02, MessageFormat.HintsFlag);
        Assert.Equal(4, MessageFormat.HintLength);
        Assert.Equal(48, MessageFormat.KeyDerivationLength);
        Assert.Equal(48, MessageFormat.StanzaSize(MessageFormat.NoFlags));
        Assert.Equal(52, MessageFormat.StanzaSize(MessageFormat.HintsFlag));
        Assert.Equal(52, MessageFormat.StanzaSize(MessageFormat.HintsFlag | MessageFormat.DisclosureFlag));
        Assert.Equal(101, MessageFormat.EnvelopeLength(Suite, 1, 1, MessageFormat.HintsFlag));
        Assert.Equal(275, MessageFormat.MinMessageLength(Suite, 1, 1, MessageFormat.HintsFlag));
        Assert.Equal(359, MessageFormat.MinMessageLength(Suite, 2, 2, MessageFormat.HintsFlag));
        Assert.Equal([1, 2, 9, 9, 9, 9], MessageFormat.StanzaAad([1, 2], [9, 9, 9, 9]));
    }

    [Fact]
    public void ParseEnvelope_ReadsHintedMessages()
    {
        byte[] header = MessageFormat.BuildHeader(Suite, 2, TestIdentities.Sequence(1, 32), MessageFormat.HintsFlag);
        byte[] message = [.. header, 0x03, .. new byte[359 - 37]];
        Envelope envelope = MessageFormat.ParseEnvelope(message);
        Assert.True(envelope.HasHints);
        Assert.Equal(52, envelope.StanzaSize);
        Assert.Equal(37, envelope.StanzaOffset(0));
        Assert.Equal(89, envelope.StanzaOffset(1));
        Assert.Equal(37 + 104 + 12, envelope.Length);
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(message.AsSpan(0, 358)));

        // Hints combine with the disclosure kind; unknown bits are rejected; the kind still has to match.
        byte[] keyMessage = With(message, 2, MessageFormat.HintsFlag | MessageFormat.DisclosureFlag);
        Assert.True(MessageFormat.ParseEnvelope(keyMessage, MessageFormat.DisclosureFlag).HasHints);
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(keyMessage));
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(message, MessageFormat.DisclosureFlag));
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(With(message, 2, 0x04)));
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(With(message, 2, 0x80)));
    }

    [Fact]
    public void RemoveRecipient_DropsTheHintWithTheStanza()
    {
        byte[] header = MessageFormat.BuildHeader(Suite, 2, TestIdentities.Sequence(1, 32), MessageFormat.HintsFlag);
        byte[] rest = [.. Enumerable.Repeat((byte)0xee, 12 + 120 + (2 * 32) + 6 + 16)];
        byte[] first = [.. Enumerable.Repeat((byte)0xa0, 52)];
        byte[] second = [.. Enumerable.Repeat((byte)0xb0, 52)];
        byte[] message = [.. header, 0x03, .. first, .. second, .. rest];

        Assert.Equal([.. header, 0x02, .. second, .. rest], MessageFormat.RemoveRecipient(message, 0));
        Assert.Equal([.. header, 0x01, .. first, .. rest], MessageFormat.RemoveRecipient(message, 1));
    }

    [Fact]
    public void Kdf_InputsMatchTheDesign()
    {
        Assert.Equal([.. "BlazorCrypto.Messaging/v1/seal"u8, 0x01], MessageFormat.HkdfInfo(Suite));
        Assert.Equal([1, 2, 3, 4], MessageFormat.HkdfSalt([1, 2], [3, 4]));
    }

    [Fact]
    public void Body_RoundTripsWithAttachmentsAndPadding()
    {
        var attachments = new AttachmentCollection();
        attachments.Add(new byte[] { 9, 8, 7 });
        attachments.Add(ReadOnlyMemory<byte>.Empty);
        byte[] content = "{\"text\":\"hi\"}"u8.ToArray();

        long bodyLength = MessageFormat.BodyLength(content.Length, attachments);
        Assert.Equal(4 + content.Length + 2 + 4 + 3 + 4, bodyLength);

        byte[] inner = BuildInner(content, attachments, padding: 5, sentAt: 1_700_000_000_123, recipients: [TestIdentities.B, TestIdentities.A]);
        InnerMessage parsed = MessageFormat.ParseInner(inner, Suite, 2);

        Assert.Equal(TestIdentities.Sequence(100, 16), parsed.MessageId.ToArray());
        Assert.Equal(1_700_000_000_123, parsed.SentAt);
        Assert.Equal(TestIdentities.A.Fingerprint.ToArray(), parsed.SenderFingerprint.ToArray());
        Assert.Equal(TestIdentities.Sequence(200, 64), parsed.Signature.ToArray());
        Assert.Equal(2, parsed.RecipientFingerprints.Count);
        Assert.Equal(TestIdentities.B.Fingerprint.ToArray(), parsed.RecipientFingerprints[0].ToArray());
        Assert.Equal(TestIdentities.A.Fingerprint.ToArray(), parsed.RecipientFingerprints[1].ToArray());
        Assert.Equal([.. TestIdentities.B.Fingerprint.Span, .. TestIdentities.A.Fingerprint.Span], parsed.RecipientFingerprintBytes.ToArray());
        Assert.Equal(content, parsed.Content.ToArray());
        Assert.Equal(bodyLength, parsed.Body.Length);
        Assert.Equal(2, parsed.Attachments.Count);
        Assert.Equal([9, 8, 7], parsed.Attachments[0].ToArray());
        Assert.True(parsed.Attachments[1].IsEmpty);
    }

    [Fact]
    public void Body_LayoutIsBigEndian()
    {
        var attachments = new AttachmentCollection();
        attachments.Add(new byte[] { 0xaa });
        byte[] body = new byte[MessageFormat.BodyLength(2, attachments)];
        MessageFormat.WriteBody(body, [0x41, 0x42], attachments);
        Assert.Equal([0, 0, 0, 2, 0x41, 0x42, 0, 1, 0, 0, 0, 1, 0xaa], body);
    }

    [Fact]
    public void ParseInner_RejectsNonZeroPadding()
    {
        byte[] inner = BuildInner([1, 2, 3], new AttachmentCollection(), padding: 4);
        MessageFormat.ParseInner(inner, Suite, 1);
        inner[^2] = 1;
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseInner(inner, Suite, 1));
    }

    [Fact]
    public void ParseInner_RejectsTruncation()
    {
        var attachments = new AttachmentCollection();
        attachments.Add(new byte[] { 1, 2, 3, 4 });
        byte[] inner = BuildInner([5, 6, 7], attachments, padding: 0);
        MessageFormat.ParseInner(inner, Suite, 1);

        for (int length = 0; length < inner.Length; length++)
        {
            Assert.Throws<MessageFormatException>(() => MessageFormat.ParseInner(inner.AsMemory(0, length), Suite, 1));
        }
    }

    [Fact]
    public void ParseInner_RejectsOversizedLengths()
    {
        byte[] inner = BuildInner([5, 6, 7], new AttachmentCollection(), padding: 0);
        BinaryPrimitives.WriteUInt32BigEndian(inner.AsSpan(152), uint.MaxValue);
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseInner(inner, Suite, 1));

        var attachments = new AttachmentCollection();
        attachments.Add(new byte[] { 1 });
        inner = BuildInner([], attachments, padding: 0);
        BinaryPrimitives.WriteUInt32BigEndian(inner.AsSpan(152 + 4 + 2), 0x8000_0000);
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseInner(inner, Suite, 1));
    }

    [Theory]
    [InlineData(long.MinValue)]
    [InlineData(-62_135_596_800_001)]
    [InlineData(253_402_300_800_000)]
    [InlineData(long.MaxValue)]
    public void ParseInner_RejectsOutOfRangeTimes(long sentAt)
    {
        byte[] inner = BuildInner([], new AttachmentCollection(), padding: 0, sentAt);
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseInner(inner, Suite, 1));
    }

    [Fact]
    public void ParseInner_RejectsARecipientListedTwice()
    {
        byte[] inner = BuildInner([1], new AttachmentCollection(), padding: 0, recipients: [TestIdentities.A, TestIdentities.B]);
        MessageFormat.ParseInner(inner, Suite, 2);
        inner = BuildInner([1], new AttachmentCollection(), padding: 0, recipients: [TestIdentities.A, TestIdentities.A]);
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseInner(inner, Suite, 2));
    }

    [Fact]
    public void SignedData_MatchesTheDesign()
    {
        byte[] signed = MessageFormat.BuildSignedData([1, 2], [9], [3], [4], [5], 0x0102030405060708, [6, 7]);
        Assert.Equal([.. "BlazorCrypto.Messaging/v1/sign"u8, 1, 2, 9, 3, 4, 5, 1, 2, 3, 4, 5, 6, 7, 8, 6, 7], signed);
        Assert.Equal([1, 2, 9], MessageFormat.ContentAad([1, 2], [9]));
    }

    // Reference values computed with the formula from https://lbarman.ch/blog/padme/.
    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 1)]
    [InlineData(2, 2)]
    [InlineData(3, 3)]
    [InlineData(100, 104)]
    [InlineData(126, 128)]
    [InlineData(127, 128)]
    [InlineData(200, 208)]
    [InlineData(1000, 1024)]
    [InlineData(1025, 1088)]
    [InlineData(65536, 65536)]
    [InlineData(65537, 67584)]
    [InlineData(1_000_000, 1_015_808)]
    [InlineData(20_971_519, 20_971_520)]
    public void PadmeLength_MatchesReference(long length, long expected) =>
        Assert.Equal(expected, MessageFormat.PadmeLength(length));

    [Fact]
    public void PadmeLength_NeverShrinksAndAddsAtMostTwelvePercent()
    {
        for (long length = 2; length < 200_000; length += 97)
        {
            long padded = MessageFormat.PadmeLength(length);
            Assert.InRange(padded, length, length + (length * 12 / 100) + 1);
        }
    }

    [Fact]
    public void AttachmentCollection_EnforcesTheLimit()
    {
        var attachments = new AttachmentCollection();
        for (int i = 0; i < MessageFormat.MaxAttachments; i++)
        {
            Assert.Equal(i, attachments.Add(ReadOnlyMemory<byte>.Empty));
        }

        Assert.Throws<InvalidOperationException>(() => attachments.Add(ReadOnlyMemory<byte>.Empty));
        Assert.Equal(65_535, attachments.Count);
    }

    private static byte[] BuildInner(byte[] content, AttachmentCollection attachments, int padding, long sentAt = 0, PublicIdentity[]? recipients = null)
    {
        recipients ??= [TestIdentities.B];
        int fixedLength = MessageFormat.InnerFixedLength(Suite, recipients.Length);
        int bodyLength = (int)MessageFormat.BodyLength(content.Length, attachments);
        byte[] inner = new byte[fixedLength + bodyLength + padding];
        byte[] fingerprints = [.. recipients.SelectMany(r => r.Fingerprint.ToArray())];
        MessageFormat.WriteInnerFields(inner, Suite, TestIdentities.Sequence(100, 16), sentAt, TestIdentities.A.Fingerprint.Span, fingerprints);
        TestIdentities.Sequence(200, 64).CopyTo(inner, MessageFormat.SignatureOffset);
        MessageFormat.WriteBody(inner.AsSpan(fixedLength, bodyLength), content, attachments);
        return inner;
    }

    private static byte[] With(byte[] data, int index, byte value)
    {
        byte[] copy = (byte[])data.Clone();
        copy[index] = value;
        return copy;
    }
}
