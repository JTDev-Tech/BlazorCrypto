namespace BlazorCrypto.Messaging.Serialization;

/// <summary>
/// Binary content inside a message, such as an image. Put it in your message type; the serializer stores the bytes
/// in the message's attachment section rather than in the serialized content.
/// </summary>
/// <remarks>
/// With <see cref="JsonMessageSerializer{T}"/>, an attachment is written as
/// <c>{"$attachment": 0, "mediaType": "image/jpeg", "fileName": "cat.jpg"}</c> and its bytes go into the attachment
/// section unencoded. In an opened message, <see cref="Data"/> points into the decrypted message: no copy is made.
/// </remarks>
[System.Text.Json.Serialization.JsonConverter(typeof(AttachmentJsonConverter))]
public sealed class Attachment
{
    /// <summary>Creates an attachment.</summary>
    /// <param name="data">The bytes.</param>
    /// <param name="mediaType">The media type, e.g. <c>"image/jpeg"</c>. Optional.</param>
    /// <param name="fileName">A file name. Optional.</param>
    public Attachment(ReadOnlyMemory<byte> data, string? mediaType = null, string? fileName = null)
    {
        Data = data;
        MediaType = mediaType;
        FileName = fileName;
    }

    /// <summary>The bytes.</summary>
    public ReadOnlyMemory<byte> Data { get; }

    /// <summary>The media type, if given.</summary>
    public string? MediaType { get; }

    /// <summary>The file name, if given.</summary>
    public string? FileName { get; }
}

/// <summary>The attachments of one message, in the order they appear in its attachment section.</summary>
public sealed class AttachmentCollection : IReadOnlyList<ReadOnlyMemory<byte>>
{
    private readonly List<ReadOnlyMemory<byte>> items = [];

    /// <summary>The number of attachments.</summary>
    public int Count => items.Count;

    /// <summary>Gets the bytes of the attachment at <paramref name="index"/>.</summary>
    public ReadOnlyMemory<byte> this[int index] => items[index];

    /// <summary>Adds an attachment's bytes and returns its index, which the serializer writes in the content.</summary>
    /// <exception cref="InvalidOperationException">The message already has the maximum of 65,535 attachments.</exception>
    public int Add(ReadOnlyMemory<byte> data)
    {
        if (items.Count == Internal.MessageFormat.MaxAttachments)
        {
            throw new InvalidOperationException($"A message can have at most {Internal.MessageFormat.MaxAttachments} attachments.");
        }

        items.Add(data);
        return items.Count - 1;
    }

    /// <inheritdoc/>
    public IEnumerator<ReadOnlyMemory<byte>> GetEnumerator() => items.GetEnumerator();

    System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
}
