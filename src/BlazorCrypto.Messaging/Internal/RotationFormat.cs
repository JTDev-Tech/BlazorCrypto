using System.Buffers.Binary;

namespace BlazorCrypto.Messaging.Internal;

/// <summary>
/// The rotation statement format (section 4.2 of docs/messaging-design.md):
/// <code>
/// statement = version (1, = 0x01) || kind (1) || issued at (8, Unix ms)
///          || identity length (2) || identity || successor length (2) || successor
///          || identity's signature (64) || successor's signature (64, only with a successor)
/// </code>
/// Both signatures are over <c>"BlazorCrypto.Messaging/v1/rotation" || everything before the signatures</c>.
/// </summary>
internal static class RotationFormat
{
    public const byte Version = 0x01;

    /// <summary>Larger than any valid statement (two P-256 rotatable identities and two signatures are under 500 bytes).</summary>
    public const int MaxLength = 1024;

    /// <summary>Builds the part of a statement the signatures cover, without the label.</summary>
    public static byte[] BuildBody(RotationKind kind, DateTimeOffset issuedAt, PublicIdentity identity, PublicIdentity? successor)
    {
        byte[] identityBytes = identity.ToBytes();
        byte[] successorBytes = successor?.ToBytes() ?? [];
        byte[] body = new byte[2 + 8 + 2 + identityBytes.Length + 2 + successorBytes.Length];
        body[0] = Version;
        body[1] = (byte)kind;
        BinaryPrimitives.WriteInt64BigEndian(body.AsSpan(2), issuedAt.ToUnixTimeMilliseconds());
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(10), (ushort)identityBytes.Length);
        identityBytes.CopyTo(body, 12);
        int at = 12 + identityBytes.Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(at), (ushort)successorBytes.Length);
        successorBytes.CopyTo(body, at + 2);
        return body;
    }

    public static byte[] SignedData(ReadOnlySpan<byte> body) => [.. MessageFormat.RotationLabel, .. body];

    /// <summary>Reads a statement's fields and checks its layout. Doesn't verify the signatures or the commitment.</summary>
    /// <exception cref="MessageFormatException">The statement is malformed.</exception>
    /// <exception cref="UnsupportedSuiteException">An identity's suite is unknown.</exception>
    public static Parsed Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length > MaxLength)
        {
            throw new MessageFormatException($"The rotation statement is {data.Length} bytes, more than the maximum of {MaxLength}.");
        }

        if (data.Length < 12)
        {
            throw new MessageFormatException("The rotation statement is too short.");
        }

        if (data[0] != Version)
        {
            throw new MessageFormatException($"Unknown rotation statement version 0x{data[0]:x2}.");
        }

        if (data[1] is not ((byte)RotationKind.Rotate or (byte)RotationKind.Revoke))
        {
            throw new MessageFormatException($"Unknown rotation statement kind 0x{data[1]:x2}.");
        }

        var kind = (RotationKind)data[1];
        DateTimeOffset issuedAt;
        try
        {
            issuedAt = DateTimeOffset.FromUnixTimeMilliseconds(BinaryPrimitives.ReadInt64BigEndian(data[2..]));
        }
        catch (ArgumentOutOfRangeException ex)
        {
            throw new MessageFormatException("The rotation statement's time is out of range.", ex);
        }

        int at = 10;
        PublicIdentity identity = PublicIdentity.FromBytes(ReadField(data, ref at));
        ReadOnlySpan<byte> successorBytes = ReadField(data, ref at);
        PublicIdentity? successor = successorBytes.IsEmpty ? null : PublicIdentity.FromBytes(successorBytes);
        int bodyLength = at;
        int identitySignature = identity.Suite.SignatureLength;
        if (data.Length != bodyLength + identitySignature + (successor?.Suite.SignatureLength ?? 0))
        {
            throw new MessageFormatException("The rotation statement's signatures have the wrong length.");
        }

        return new Parsed(
            kind,
            issuedAt,
            identity,
            successor,
            data[..bodyLength].ToArray(),
            data.Slice(bodyLength, identitySignature).ToArray(),
            successor is null ? null : data[(bodyLength + identitySignature)..].ToArray());
    }

    private static ReadOnlySpan<byte> ReadField(ReadOnlySpan<byte> data, ref int at)
    {
        if (data.Length < at + 2)
        {
            throw new MessageFormatException("The rotation statement is truncated.");
        }

        int length = BinaryPrimitives.ReadUInt16BigEndian(data[at..]);
        at += 2;
        if (data.Length < at + length)
        {
            throw new MessageFormatException("The rotation statement is truncated.");
        }

        ReadOnlySpan<byte> field = data.Slice(at, length);
        at += length;
        return field;
    }

    /// <summary>A parsed, not yet verified, statement.</summary>
    public sealed record Parsed(
        RotationKind Kind,
        DateTimeOffset IssuedAt,
        PublicIdentity Identity,
        PublicIdentity? Successor,
        byte[] Body,
        byte[] IdentitySignature,
        byte[]? SuccessorSignature);
}
