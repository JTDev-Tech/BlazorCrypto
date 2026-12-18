using System.Buffers;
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
    public void Serialize(T value, IBufferWriter<byte> output, AttachmentCollection attachments) => throw new NotImplementedException();

    /// <inheritdoc/>
    public T Deserialize(ReadOnlySpan<byte> content, AttachmentCollection attachments) => throw new NotImplementedException();
}
