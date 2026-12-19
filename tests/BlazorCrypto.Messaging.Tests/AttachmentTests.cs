using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using BlazorCrypto.Messaging.Serialization;

namespace BlazorCrypto.Messaging.Tests;

public sealed record PhotoMessage(string Caption, Attachment? Photo);

public sealed record Album(string Title, List<Attachment> Photos);

[JsonSerializable(typeof(PhotoMessage))]
[JsonSerializable(typeof(Album))]
[JsonSerializable(typeof(Attachment))]
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
internal sealed partial class AttachmentJson : JsonSerializerContext;

public class AttachmentTests
{
    private static readonly JsonMessageSerializer<PhotoMessage> Photos = new(AttachmentJson.Default.PhotoMessage);

    [Fact]
    public void Attachment_IsAReferenceNotBase64()
    {
        var attachments = new AttachmentCollection();
        string json = Serialize(Photos, new PhotoMessage("cat", new Attachment(new byte[] { 1, 2, 3 }, "image/jpeg", "cat.jpg")), attachments);

        Assert.Equal("{\"caption\":\"cat\",\"photo\":{\"$attachment\":0,\"mediaType\":\"image/jpeg\",\"fileName\":\"cat.jpg\"}}", json);
        Assert.Single(attachments);
        Assert.Equal([1, 2, 3], attachments[0].ToArray());
    }

    [Fact]
    public void Attachment_RoundTripsWithoutCopying()
    {
        byte[] bytes = [1, 2, 3, 4];
        var attachments = new AttachmentCollection();
        byte[] content = Encoding.UTF8.GetBytes(Serialize(Photos, new PhotoMessage("x", new Attachment(bytes, "image/png")), attachments));

        PhotoMessage read = Photos.Deserialize(content, attachments);
        Assert.Equal("x", read.Caption);
        Assert.Equal("image/png", read.Photo!.MediaType);
        Assert.Null(read.Photo.FileName);
        Assert.True(System.Runtime.InteropServices.MemoryMarshal.TryGetArray(read.Photo.Data, out ArraySegment<byte> segment));
        Assert.Same(bytes, segment.Array);
    }

    [Fact]
    public void OptionalFieldsAndNullAttachments()
    {
        var attachments = new AttachmentCollection();
        Assert.Equal("{\"caption\":\"none\",\"photo\":null}", Serialize(Photos, new PhotoMessage("none", null), attachments));
        Assert.Empty(attachments);
        Assert.Equal("{\"caption\":\"bare\",\"photo\":{\"$attachment\":0}}", Serialize(Photos, new PhotoMessage("bare", new Attachment(ReadOnlyMemory<byte>.Empty)), attachments));
        Assert.Null(Photos.Deserialize("{\"caption\":\"none\",\"photo\":null}"u8, new AttachmentCollection()).Photo);
    }

    [Fact]
    public void ListsGetConsecutiveIndexes()
    {
        var serializer = new JsonMessageSerializer<Album>(AttachmentJson.Default.Album);
        var attachments = new AttachmentCollection();
        var album = new Album("trip", [new(new byte[] { 1 }), new(new byte[] { 2, 2 }), new(new byte[] { 3, 3, 3 })]);
        string json = Serialize(serializer, album, attachments);

        Assert.Contains("[{\"$attachment\":0},{\"$attachment\":1},{\"$attachment\":2}]", json, StringComparison.Ordinal);
        Album read = serializer.Deserialize(Encoding.UTF8.GetBytes(json), attachments);
        Assert.Equal([1, 2, 3], read.Photos.Select(p => p.Data.Length));
        Assert.Equal([3, 3, 3], read.Photos[2].Data.ToArray());
    }

    [Theory]
    [InlineData("{\"caption\":\"x\",\"photo\":{}}")]
    [InlineData("{\"caption\":\"x\",\"photo\":{\"$attachment\":1}}")]
    [InlineData("{\"caption\":\"x\",\"photo\":{\"$attachment\":-1}}")]
    [InlineData("{\"caption\":\"x\",\"photo\":{\"$attachment\":0.5}}")]
    [InlineData("{\"caption\":\"x\",\"photo\":{\"$attachment\":\"0\"}}")]
    [InlineData("{\"caption\":\"x\",\"photo\":{\"$attachment\":0,\"$attachment\":0}}")]
    [InlineData("{\"caption\":\"x\",\"photo\":{\"$attachment\":0,\"mediaType\":5}}")]
    [InlineData("{\"caption\":\"x\",\"photo\":{\"$attachment\":0,\"fileName\":[]}}")]
    [InlineData("{\"caption\":\"x\",\"photo\":0}")]
    [InlineData("{\"caption\":\"x\",\"photo\":\"AQID\"}")]
    public void InvalidReferencesAreRejected(string json)
    {
        var attachments = new AttachmentCollection();
        attachments.Add(new byte[] { 1 });
        Assert.ThrowsAny<JsonException>(() => Photos.Deserialize(Encoding.UTF8.GetBytes(json), attachments));
    }

    [Fact]
    public void UnknownPropertiesAreSkipped()
    {
        var attachments = new AttachmentCollection();
        attachments.Add(new byte[] { 7 });
        PhotoMessage read = Photos.Deserialize("{\"caption\":\"x\",\"photo\":{\"width\":{\"a\":[1,2]},\"$attachment\":0,\"fileName\":null}}"u8, attachments);
        Assert.Equal([7], read.Photo!.Data.ToArray());
        Assert.Null(read.Photo.FileName);
    }

    [Fact]
    public void OutsideAMessageSerializerItThrows()
    {
        Assert.Throws<InvalidOperationException>(() => JsonSerializer.Serialize(new Attachment(new byte[] { 1 }), AttachmentJson.Default.Attachment));
        Assert.Throws<InvalidOperationException>(() => JsonSerializer.Deserialize("{\"$attachment\":0}", AttachmentJson.Default.Attachment));
    }

    [Fact]
    public void ContextIsRestoredAfterErrors()
    {
        var attachments = new AttachmentCollection();
        Assert.ThrowsAny<JsonException>(() => Photos.Deserialize("{\"photo\":{}}"u8, attachments));
        Assert.Throws<InvalidOperationException>(() => JsonSerializer.Serialize(new Attachment(new byte[] { 1 }), AttachmentJson.Default.Attachment));
    }

    private static string Serialize<T>(JsonMessageSerializer<T> serializer, T value, AttachmentCollection attachments)
    {
        var output = new ArrayBufferWriter<byte>();
        serializer.Serialize(value, output, attachments);
        return Encoding.UTF8.GetString(output.WrittenSpan);
    }
}
