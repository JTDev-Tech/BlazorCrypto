using System.Buffers;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace BlazorCrypto.Messaging.Serialization;

/// <summary>
/// The default serializer: System.Text.Json with source-generated metadata, so it is trim and AOT safe.
/// <see cref="Attachment"/> values are written as references to the attachment section, not as base64.
/// </summary>
/// <typeparam name="T">The message type.</typeparam>
public sealed class JsonMessageSerializer<T> : IMessageSerializer<T>
{
    /// <summary>Creates a serializer.</summary>
    /// <param name="jsonTypeInfo">The source-generated metadata for <typeparamref name="T"/>, e.g. <c>AppJson.Default.ChatMessage</c>.</param>
    public JsonMessageSerializer(JsonTypeInfo<T> jsonTypeInfo)
    {
        ArgumentNullException.ThrowIfNull(jsonTypeInfo);
        JsonTypeInfo = jsonTypeInfo;
    }

    /// <summary>The metadata used to serialize <typeparamref name="T"/>.</summary>
    public JsonTypeInfo<T> JsonTypeInfo { get; }

    /// <inheritdoc/>
    public void Serialize(T value, IBufferWriter<byte> output, AttachmentCollection attachments)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(attachments);
        JsonSerializerOptions options = JsonTypeInfo.Options;
        using AttachmentContext.Scope scope = AttachmentContext.Enter(attachments);
        using var writer = new Utf8JsonWriter(output, new JsonWriterOptions
        {
            Encoder = options.Encoder,
            Indented = options.WriteIndented,
            MaxDepth = options.MaxDepth,
        });
        JsonSerializer.Serialize(writer, value, JsonTypeInfo);
    }

    /// <inheritdoc/>
    /// <remarks>Returns <see langword="null"/> for JSON <c>null</c>, as <see cref="JsonSerializer"/> does.</remarks>
    public T Deserialize(ReadOnlySpan<byte> content, AttachmentCollection attachments)
    {
        ArgumentNullException.ThrowIfNull(attachments);
        using AttachmentContext.Scope scope = AttachmentContext.Enter(attachments);
        return JsonSerializer.Deserialize(content, JsonTypeInfo)!;
    }
}
