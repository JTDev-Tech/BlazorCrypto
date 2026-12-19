using System.Text.Json.Serialization;
using BlazorCrypto.Messaging.Serialization;

namespace BlazorCrypto.Sample;

/// <summary>A chat message. The image's bytes travel raw in the sealed message, not as base64 in the JSON.</summary>
public sealed record ChatMessage(string Text, Attachment? Image);

/// <summary>Source-generated JSON for <see cref="ChatMessage"/>, so serialization is trim safe.</summary>
[JsonSerializable(typeof(ChatMessage))]
internal sealed partial class ChatJson : JsonSerializerContext;
