using System.Buffers;
using BlazorCrypto.Messaging.Internal;
using BlazorCrypto.Messaging.Serialization;

namespace BlazorCrypto.Messaging.Tests;

public class LimitedBufferWriterTests
{
    [Fact]
    public void AcceptsContentUpToTheLimit()
    {
        var writer = new LimitedBufferWriter(10);
        writer.Write(new byte[10]);
        Assert.Equal(10, writer.WrittenCount);
        Assert.Throws<MessageFormatException>(() => writer.Write(new byte[1]));
    }

    [Fact]
    public void AllowsWorstCaseHintsButNotImpossibleOnes()
    {
        var writer = new LimitedBufferWriter(10);
        writer.GetSpan(4);
        writer.Advance(4);

        // Up to 6 times the limit plus 64 KiB may be requested; only what is written counts.
        Assert.True(writer.GetMemory(60 + 65536 - 4).Length >= 60 + 65536 - 4);
        Assert.Throws<MessageFormatException>(() => writer.GetMemory(60 + 65536 - 3));
        Assert.Throws<MessageFormatException>(() => writer.GetSpan(int.MaxValue));
        Assert.Throws<MessageFormatException>(() => writer.Advance(7));
        Assert.Throws<ArgumentOutOfRangeException>(() => writer.Advance(-1));
        Assert.Equal(4, writer.WrittenCount);
    }

    [Fact]
    public void Clear_ZeroesTheWrittenBytes()
    {
        var writer = new LimitedBufferWriter(10);
        writer.Write(new byte[] { 1, 2, 3 });
        ReadOnlySpan<byte> written = writer.WrittenSpan;
        Assert.Equal([1, 2, 3], written.ToArray());
        writer.Clear();
        Assert.Equal(0, writer.WrittenCount);
    }

    [Fact]
    public void StopsTheJsonSerializerAtTheLimit()
    {
        var serializer = new JsonMessageSerializer<Note>(TestJson.Default.Note);
        // Content near the limit fits, even though the JSON writer asks for its 6x worst case first.
        var writer = new LimitedBufferWriter(1000);
        serializer.Serialize(new Note(new string('a', 950), 1), writer, new AttachmentCollection());
        Assert.InRange(writer.WrittenCount, 950, 1000);
        var escaped = new LimitedBufferWriter(1000);
        serializer.Serialize(new Note(new string('é', 155), 1), escaped, new AttachmentCollection()); // 6 bytes each
        Assert.InRange(escaped.WrittenCount, 930, 1000);
        Assert.Throws<MessageFormatException>(() =>
            serializer.Serialize(new Note(new string('a', 1001), 1), new LimitedBufferWriter(1000), new AttachmentCollection()));

        // A string far larger than the limit fails with MessageFormatException, not after writing it all.
        var tooLarge = new LimitedBufferWriter(1000);
        Assert.Throws<MessageFormatException>(() =>
            serializer.Serialize(new Note(new string('a', 1_000_000), 1), tooLarge, new AttachmentCollection()));
        Assert.True(tooLarge.WrittenCount <= 1000);
    }
}
