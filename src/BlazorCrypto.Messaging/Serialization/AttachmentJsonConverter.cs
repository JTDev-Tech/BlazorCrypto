using System.Text.Json;
using System.Text.Json.Serialization;

namespace BlazorCrypto.Messaging.Serialization;

/// <summary>
/// Writes an <see cref="Attachment"/> as a reference to the message's attachment section:
/// <c>{"$attachment": 0, "mediaType": "image/jpeg", "fileName": "cat.jpg"}</c>. Applied to <see cref="Attachment"/>
/// automatically; it only works inside <see cref="JsonMessageSerializer{T}"/>, which supplies the attachments.
/// </summary>
public sealed class AttachmentJsonConverter : JsonConverter<Attachment>
{
    private const string IndexProperty = "$attachment";
    private const string MediaTypeProperty = "mediaType";
    private const string FileNameProperty = "fileName";

    /// <inheritdoc/>
    /// <exception cref="InvalidOperationException">Called outside <see cref="JsonMessageSerializer{T}"/>.</exception>
    public override void Write(Utf8JsonWriter writer, Attachment value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(value);
        AttachmentCollection attachments = AttachmentContext.Current;

        writer.WriteStartObject();
        writer.WriteNumber(IndexProperty, attachments.Add(value.Data));
        if (value.MediaType is not null)
        {
            writer.WriteString(MediaTypeProperty, value.MediaType);
        }

        if (value.FileName is not null)
        {
            writer.WriteString(FileNameProperty, value.FileName);
        }

        writer.WriteEndObject();
    }

    /// <inheritdoc/>
    /// <exception cref="InvalidOperationException">Called outside <see cref="JsonMessageSerializer{T}"/>.</exception>
    /// <exception cref="JsonException">The value is not a valid attachment reference.</exception>
    public override Attachment Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        AttachmentCollection attachments = AttachmentContext.Current;
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            throw new JsonException("An attachment must be a JSON object.");
        }

        int? index = null;
        string? mediaType = null;
        string? fileName = null;
        while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
        {
            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw new JsonException("Expected a property name in an attachment.");
            }

            if (reader.ValueTextEquals(IndexProperty))
            {
                reader.Read();
                if (index is not null)
                {
                    throw new JsonException("An attachment has more than one index.");
                }

                if (reader.TokenType != JsonTokenType.Number || !reader.TryGetInt32(out int value) || value < 0 || value >= attachments.Count)
                {
                    throw new JsonException($"An attachment index must be an integer from 0 to {attachments.Count - 1}.");
                }

                index = value;
            }
            else if (reader.ValueTextEquals(MediaTypeProperty))
            {
                reader.Read();
                mediaType = ReadOptionalString(ref reader, MediaTypeProperty);
            }
            else if (reader.ValueTextEquals(FileNameProperty))
            {
                reader.Read();
                fileName = ReadOptionalString(ref reader, FileNameProperty);
            }
            else
            {
                // Unknown properties are skipped, so later versions can add some.
                reader.Read();
                reader.Skip();
            }
        }

        if (index is null)
        {
            throw new JsonException($"An attachment has no \"{IndexProperty}\" index.");
        }

        return new Attachment(attachments[index.Value], mediaType, fileName);
    }

    private static string? ReadOptionalString(ref Utf8JsonReader reader, string property) => reader.TokenType switch
    {
        JsonTokenType.String => reader.GetString(),
        JsonTokenType.Null => null,
        _ => throw new JsonException($"An attachment's \"{property}\" must be a string."),
    };
}
