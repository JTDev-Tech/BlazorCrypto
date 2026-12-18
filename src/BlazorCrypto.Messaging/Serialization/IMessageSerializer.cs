using System.Buffers;

namespace BlazorCrypto.Messaging.Serialization;

/// <summary>Turns a message object into bytes and back. Binary content goes in the <see cref="AttachmentCollection"/>.</summary>
/// <typeparam name="T">The message type.</typeparam>
public interface IMessageSerializer<T>
{
    /// <summary>Writes <paramref name="value"/> to <paramref name="output"/>, adding any binary content to <paramref name="attachments"/>.</summary>
    void Serialize(T value, IBufferWriter<byte> output, AttachmentCollection attachments);

    /// <summary>Reads a message written by <see cref="Serialize"/>. Only called once the message has been authenticated.</summary>
    T Deserialize(ReadOnlySpan<byte> content, AttachmentCollection attachments);
}
