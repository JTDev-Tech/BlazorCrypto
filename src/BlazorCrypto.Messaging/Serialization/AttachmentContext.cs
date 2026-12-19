namespace BlazorCrypto.Messaging.Serialization;

/// <summary>
/// The <see cref="AttachmentCollection"/> of the message being serialized or deserialized on this thread, for
/// <see cref="AttachmentJsonConverter"/>. Serializer calls are synchronous, so a thread-static field is enough.
/// </summary>
internal static class AttachmentContext
{
    [ThreadStatic]
    private static AttachmentCollection? current;

    /// <exception cref="InvalidOperationException">No message is being serialized on this thread.</exception>
    public static AttachmentCollection Current => current ?? throw new InvalidOperationException(
        $"An {nameof(Attachment)} can only be serialized as part of a message, with {nameof(JsonMessageSerializer<object>)}.");

    /// <summary>Makes <paramref name="attachments"/> current until the returned scope is disposed.</summary>
    public static Scope Enter(AttachmentCollection attachments)
    {
        AttachmentCollection? previous = current;
        current = attachments;
        return new Scope(previous);
    }

    public readonly struct Scope(AttachmentCollection? previous) : IDisposable
    {
        public void Dispose() => current = previous;
    }
}
