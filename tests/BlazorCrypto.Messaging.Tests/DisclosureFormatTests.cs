using System.Buffers;
using BlazorCrypto.Messaging.Internal;
using BlazorCrypto.Messaging.Serialization;

namespace BlazorCrypto.Messaging.Tests;

public class DisclosureFormatTests
{
    private static readonly CipherSuite Suite = CipherSuite.X25519Ed25519;

    [Fact]
    public void Package_RoundTrips()
    {
        byte[] package = DisclosureFormat.BuildPackage([1, 2, 3], [4, 5]);
        Assert.Equal([0xD1, 0, 0, 0, 3, 1, 2, 3, 4, 5], package);

        (ReadOnlyMemory<byte> keyMessage, ReadOnlyMemory<byte> original) = DisclosureFormat.ParsePackage(package);
        Assert.Equal([1, 2, 3], keyMessage.ToArray());
        Assert.Equal([4, 5], original.ToArray());
    }

    [Fact]
    public void ParsePackage_RejectsBadFraming()
    {
        Assert.Throws<MessageFormatException>(() => DisclosureFormat.ParsePackage(new byte[] { 0xD1, 0, 0, 0 }));
        Assert.Throws<MessageFormatException>(() => DisclosureFormat.ParsePackage(new byte[] { 0x01, 0, 0, 0, 1, 9 }));
        Assert.Throws<MessageFormatException>(() => DisclosureFormat.ParsePackage(new byte[] { 0xD2, 0, 0, 0, 1, 9 }));

        // Zero, longer than the package, larger than the cap, or negative.
        Assert.Throws<MessageFormatException>(() => DisclosureFormat.ParsePackage(new byte[] { 0xD1, 0, 0, 0, 0, 9 }));
        Assert.Throws<MessageFormatException>(() => DisclosureFormat.ParsePackage(new byte[] { 0xD1, 0, 0, 0, 2, 9 }));
        Assert.Throws<MessageFormatException>(() => DisclosureFormat.ParsePackage((byte[])[0xD1, 0, 0, 0x40, 1, .. new byte[16_385]]));
        Assert.Throws<MessageFormatException>(() => DisclosureFormat.ParsePackage(new byte[] { 0xD1, 0xff, 0xff, 0xff, 0xff, 9 }));

        // An empty original parses here; it is rejected when the original is read.
        (_, ReadOnlyMemory<byte> original) = DisclosureFormat.ParsePackage(new byte[] { 0xD1, 0, 0, 0, 1, 9 });
        Assert.True(original.IsEmpty);
    }

    [Fact]
    public void KeyPayload_RoundTripsAndRejectsOtherLayouts()
    {
        var writer = new ArrayBufferWriter<byte>();
        byte[] key = TestIdentities.Sequence(1, 32);
        byte[] hash = TestIdentities.Sequence(100, 32);
        DisclosureKeySerializer.Instance.Serialize(new DisclosureKey(key, hash), writer, new AttachmentCollection());
        Assert.Equal([0x01, .. key, .. hash], writer.WrittenSpan.ToArray());

        DisclosureKey read = DisclosureKeySerializer.Instance.Deserialize(writer.WrittenSpan, new AttachmentCollection());
        Assert.Equal(key, read.ContentKey);
        Assert.Equal(hash, read.OriginalHash);

        byte[] payload = writer.WrittenSpan.ToArray();
        Assert.Throws<MessageFormatException>(() => DisclosureKeySerializer.Instance.Deserialize(payload.AsSpan(0, 64), new AttachmentCollection()));
        Assert.Throws<MessageFormatException>(() => DisclosureKeySerializer.Instance.Deserialize([0x02, .. payload[1..]], new AttachmentCollection()));
        var attachments = new AttachmentCollection();
        attachments.Add(new byte[] { 1 });
        Assert.Throws<MessageFormatException>(() => DisclosureKeySerializer.Instance.Deserialize(payload, attachments));
    }

    [Fact]
    public void Flags_SeparateKeyMessagesFromOrdinaryMessages()
    {
        byte[] header = MessageFormat.BuildHeader(Suite, 1, TestIdentities.Sequence(1, 32), MessageFormat.DisclosureFlag);
        Assert.Equal(0x01, header[2]);
        byte[] keyMessage = [.. header, 0x01, .. new byte[234]];

        Assert.Equal([0], MessageFormat.ParseEnvelope(keyMessage, MessageFormat.DisclosureFlag).PresentIndices);
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(keyMessage));

        byte[] ordinary = [.. MessageFormat.BuildHeader(Suite, 1, TestIdentities.Sequence(1, 32)), 0x01, .. new byte[234]];
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(ordinary, MessageFormat.DisclosureFlag));

        // A package is never mistaken for a message, nor a message for a package.
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseEnvelope(DisclosureFormat.BuildPackage(ordinary, [])));
        Assert.Throws<MessageFormatException>(() => SealedMessage.RemoveRecipient(DisclosureFormat.BuildPackage(ordinary, []), 0));
    }

    [Fact]
    public void Original_IsTheHeaderIvAndCiphertextWithoutMaskOrStanzas()
    {
        // Two recipients, the first removed: header, mask 0x02, one stanza (0xaa), IV (0xbb), ciphertext (0xcc).
        byte[] header = MessageFormat.BuildHeader(Suite, 2, TestIdentities.Sequence(1, 32));
        byte[] iv = [.. Enumerable.Repeat((byte)0xbb, 12)];
        byte[] ciphertext = [.. Enumerable.Repeat((byte)0xcc, 120 + 64 + 6 + 16)];
        byte[] message = [.. header, 0x02, .. Enumerable.Repeat((byte)0xaa, 48), .. iv, .. ciphertext];

        byte[] original = MessageFormat.ExtractOriginal(message);
        Assert.Equal([.. header, .. iv, .. ciphertext], original);
        Assert.Equal((Suite, 2, 36), MessageFormat.ParseOriginal(original));

        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseOriginal(original.AsSpan(0, original.Length - 1)));
        byte[] flagged = (byte[])original.Clone();
        flagged[2] = MessageFormat.DisclosureFlag;
        Assert.Throws<MessageFormatException>(() => MessageFormat.ParseOriginal(flagged));
    }
}
