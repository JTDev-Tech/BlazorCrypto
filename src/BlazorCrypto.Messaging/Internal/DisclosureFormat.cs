using System.Buffers;
using System.Buffers.Binary;
using BlazorCrypto.Messaging.Serialization;

namespace BlazorCrypto.Messaging.Internal;

/// <summary>
/// The disclosure package of section 6.8 of docs/messaging-design.md:
/// <c>0xD1 || key message length (4) || key message || original</c>, where the key message is a sealed message with
/// the disclosure flag whose content is <see cref="DisclosureKey"/>, and the original is
/// <c>header || content IV || ciphertext</c> of the disclosed message. Pure functions with no browser calls.
/// </summary>
internal static class DisclosureFormat
{
    /// <summary>The first byte of a disclosure package. Not a message version, so a package never parses as a message.</summary>
    public const byte PackageMarker = 0xD1;

    /// <summary>The marker and the key message length.</summary>
    public const int PrefixLength = 1 + 4;

    /// <summary>
    /// The longest key message accepted: its content is 65 bytes, so even with 64 recipients and padding it stays
    /// well under this. Keeps a package's size bounded by the original's cap plus this.
    /// </summary>
    public const int MaxKeyMessageLength = 16 * 1024;

    /// <summary>The version byte of the key message's content.</summary>
    public const byte KeyPayloadVersion = 0x01;

    /// <summary><c>version || content key || SHA-256(original)</c>.</summary>
    public const int KeyPayloadLength = 1 + MessageFormat.KeyLength + 32;

    public static byte[] BuildPackage(ReadOnlySpan<byte> keyMessage, ReadOnlySpan<byte> original)
    {
        byte[] package = new byte[PrefixLength + keyMessage.Length + original.Length];
        package[0] = PackageMarker;
        BinaryPrimitives.WriteInt32BigEndian(package.AsSpan(1, 4), keyMessage.Length);
        keyMessage.CopyTo(package.AsSpan(PrefixLength));
        original.CopyTo(package.AsSpan(PrefixLength + keyMessage.Length));
        return package;
    }

    /// <summary>Splits a package into its key message and original. Checks only the framing.</summary>
    /// <exception cref="MessageFormatException">Not a disclosure package, or a bad length.</exception>
    public static (ReadOnlyMemory<byte> KeyMessage, ReadOnlyMemory<byte> Original) ParsePackage(ReadOnlyMemory<byte> package)
    {
        ReadOnlySpan<byte> span = package.Span;
        if (span.Length < PrefixLength)
        {
            throw new MessageFormatException("The disclosure package is too short.");
        }

        if (span[0] != PackageMarker)
        {
            throw new MessageFormatException(span[0] == MessageFormat.Version
                ? "This is a sealed message, not a disclosure package: open it with OpenAsync."
                : $"Unknown disclosure package marker 0x{span[0]:x2}.");
        }

        int keyMessageLength = BinaryPrimitives.ReadInt32BigEndian(span.Slice(1, 4));
        if (keyMessageLength is < 1 or > MaxKeyMessageLength || keyMessageLength > span.Length - PrefixLength)
        {
            throw new MessageFormatException("The disclosure package's key message length is invalid.");
        }

        return (package.Slice(PrefixLength, keyMessageLength), package[(PrefixLength + keyMessageLength)..]);
    }
}

/// <summary>The content of a disclosure's key message.</summary>
/// <param name="ContentKey">The disclosed message's AES-256-GCM content key.</param>
/// <param name="OriginalHash">SHA-256 of the disclosed original, which binds the key to it.</param>
internal sealed record DisclosureKey(byte[] ContentKey, byte[] OriginalHash);

/// <summary>Writes and reads <c>version || content key || SHA-256(original)</c>, with no attachments.</summary>
internal sealed class DisclosureKeySerializer : IMessageSerializer<DisclosureKey>
{
    public static DisclosureKeySerializer Instance { get; } = new();

    public void Serialize(DisclosureKey value, IBufferWriter<byte> output, AttachmentCollection attachments)
    {
        Span<byte> span = output.GetSpan(DisclosureFormat.KeyPayloadLength)[..DisclosureFormat.KeyPayloadLength];
        span[0] = DisclosureFormat.KeyPayloadVersion;
        value.ContentKey.CopyTo(span[1..]);
        value.OriginalHash.CopyTo(span[(1 + MessageFormat.KeyLength)..]);
        output.Advance(DisclosureFormat.KeyPayloadLength);
    }

    public DisclosureKey Deserialize(ReadOnlySpan<byte> content, AttachmentCollection attachments)
    {
        if (content.Length != DisclosureFormat.KeyPayloadLength || attachments.Count != 0 || content[0] != DisclosureFormat.KeyPayloadVersion)
        {
            throw new MessageFormatException("The disclosure's key message has an unknown layout.");
        }

        return new DisclosureKey(content.Slice(1, MessageFormat.KeyLength).ToArray(), content[(1 + MessageFormat.KeyLength)..].ToArray());
    }
}
