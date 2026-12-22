using System.Buffers.Binary;
using System.Buffers.Text;
using BlazorCrypto.Messaging.Internal;

namespace BlazorCrypto.Messaging.Protection;

/// <summary>
/// An identity wrapped with a PIN and a device key (section 5.2 of docs/messaging-design.md). Kept on the device
/// that created it, through <see cref="IIdentityStore"/>; it can't be unlocked anywhere else.
/// </summary>
public sealed class PinProtectedIdentity
{
    private readonly byte[] salt;
    private readonly byte[] outerIv;
    private readonly byte[] outerCiphertext;

    internal PinProtectedIdentity(PublicIdentity publicIdentity, Guid deviceKeyId, int iterations, byte[] salt, byte[] outerIv, byte[] outerCiphertext)
    {
        PublicIdentity = publicIdentity;
        DeviceKeyId = deviceKeyId;
        Iterations = iterations;
        this.salt = salt;
        this.outerIv = outerIv;
        this.outerCiphertext = outerCiphertext;
        Header = BuildHeader(publicIdentity, deviceKeyId, iterations, salt);
    }

    /// <summary>The identity's public half, readable without the PIN.</summary>
    public PublicIdentity PublicIdentity { get; }

    /// <summary>The ID of the device key in <see cref="IDeviceKeyStore"/>.</summary>
    public Guid DeviceKeyId { get; }

    /// <summary>The PBKDF2 iteration count of the PIN layer.</summary>
    internal int Iterations { get; }

    internal ReadOnlyMemory<byte> Salt => salt;

    internal ReadOnlyMemory<byte> OuterIv => outerIv;

    internal ReadOnlyMemory<byte> OuterCiphertext => outerCiphertext;

    /// <summary>Everything before the outer IV: the associated data of every layer.</summary>
    internal byte[] Header { get; }

    /// <summary>Decodes a blob written by <see cref="ToBytes"/>.</summary>
    /// <exception cref="MessageFormatException">
    /// The data is invalid, or its iteration count is outside <see cref="IdentityProtectionOptions.MinIterations"/> to
    /// <see cref="IdentityProtectionOptions.MaxIterations"/>.
    /// </exception>
    /// <exception cref="UnsupportedSuiteException">The identity's suite is unknown.</exception>
    public static PinProtectedIdentity FromBytes(ReadOnlySpan<byte> data)
    {
        var reader = new ProtectionFormat.Reader(data);
        PublicIdentity identity = reader.ReadHeaderStart(ProtectionFormat.KindPin);
        var deviceKeyId = new Guid(reader.Read(16), bigEndian: true);
        int iterations = reader.ReadIterations();
        byte[] salt = reader.Read(ProtectionFormat.SaltLength).ToArray();
        byte[] outerIv = reader.Read(ProtectionFormat.IvLength).ToArray();
        ReadOnlySpan<byte> outer = reader.ReadRest();
        if (outer.Length < ProtectionFormat.MinWrappedPairLength + ProtectionFormat.TagLength)
        {
            throw new MessageFormatException("The PIN-protected identity is too short.");
        }

        return new PinProtectedIdentity(identity, deviceKeyId, iterations, salt, outerIv, outer.ToArray());
    }

    /// <summary>Encodes the blob.</summary>
    public byte[] ToBytes() => [.. Header, .. outerIv, .. outerCiphertext];

    /// <summary>Decodes a blob written by <see cref="ToBase64Url"/>.</summary>
    /// <exception cref="MessageFormatException">The text is invalid.</exception>
    /// <exception cref="UnsupportedSuiteException">The identity's suite is unknown.</exception>
    public static PinProtectedIdentity FromBase64Url(string text) => FromBytes(ProtectionFormat.DecodeBase64Url(text));

    /// <summary>The base64url encoding of <see cref="ToBytes"/>.</summary>
    public string ToBase64Url() => Base64Url.EncodeToString(ToBytes());

    internal static byte[] BuildHeader(PublicIdentity identity, Guid deviceKeyId, int iterations, ReadOnlySpan<byte> salt)
    {
        Span<byte> id = stackalloc byte[16];
        deviceKeyId.TryWriteBytes(id, bigEndian: true, out _);
        Span<byte> count = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(count, iterations);
        return [.. ProtectionFormat.HeaderStart(ProtectionFormat.KindPin, identity), .. id, .. count, .. salt];
    }
}

/// <summary>
/// An identity wrapped with a password (section 5.3 of docs/messaging-design.md), for the app to store on its server
/// so the user can restore the identity on other devices.
/// </summary>
public sealed class PasswordProtectedIdentity
{
    private readonly byte[] salt;

    internal PasswordProtectedIdentity(
        PublicIdentity publicIdentity, int iterations, byte[] salt, WrappedKey signingKey, WrappedKey agreementKey, WrappedNextKeys? next = null)
    {
        if (publicIdentity.IsRotatable != next is not null)
        {
            throw new MessageFormatException("A rotatable identity's backup holds its next keys, and only a rotatable identity's does.");
        }

        PublicIdentity = publicIdentity;
        Iterations = iterations;
        this.salt = salt;
        SigningKey = signingKey;
        AgreementKey = agreementKey;
        Next = next;
        Header = BuildHeader(publicIdentity, iterations, salt, next?.PublicKeys);
    }

    /// <summary>The identity's public half, readable without the password.</summary>
    public PublicIdentity PublicIdentity { get; }

    /// <summary>The PBKDF2 iteration count the backup was made with.</summary>
    public int Iterations { get; }

    internal ReadOnlyMemory<byte> Salt => salt;

    internal WrappedKey SigningKey { get; }

    internal WrappedKey AgreementKey { get; }

    /// <summary>A rotatable identity's next keys (section 4.1): only ever stored here, never in a PIN blob.</summary>
    internal WrappedNextKeys? Next { get; }

    /// <summary>Everything before the wrapped keys: their associated data.</summary>
    internal byte[] Header { get; }

    /// <summary>Decodes a backup written by <see cref="ToBytes"/>.</summary>
    /// <exception cref="MessageFormatException">
    /// The data is invalid, or its iteration count is outside <see cref="IdentityProtectionOptions.MinIterations"/> to
    /// <see cref="IdentityProtectionOptions.MaxIterations"/>.
    /// </exception>
    /// <exception cref="UnsupportedSuiteException">The identity's suite is unknown.</exception>
    public static PasswordProtectedIdentity FromBytes(ReadOnlySpan<byte> data)
    {
        var reader = new ProtectionFormat.Reader(data);
        PublicIdentity identity = reader.ReadHeaderStart(ProtectionFormat.KindPassword);
        byte kdf = reader.Read(1)[0];
        if (kdf != ProtectionFormat.KdfPbkdf2Sha256)
        {
            throw new MessageFormatException($"Unknown key derivation function 0x{kdf:x2}.");
        }

        int iterations = reader.ReadIterations();
        byte[] salt = reader.Read(ProtectionFormat.SaltLength).ToArray();
        PublicIdentity? nextKeys = null;
        if (identity.IsRotatable)
        {
            int length = BinaryPrimitives.ReadUInt16BigEndian(reader.Read(2));
            nextKeys = PublicIdentity.FromBytes(reader.Read(length));
            if (nextKeys.IsRotatable || !identity.CommitsTo(nextKeys))
            {
                throw new MessageFormatException("The backup's next keys are not the ones the identity committed to.");
            }
        }

        WrappedKey signing = reader.ReadWrappedKey();
        WrappedKey agreement = reader.ReadWrappedKey();
        WrappedNextKeys? next = nextKeys is null ? null : new WrappedNextKeys(nextKeys, reader.ReadWrappedKey(), reader.ReadWrappedKey());
        reader.EnsureEnd();
        return new PasswordProtectedIdentity(identity, iterations, salt, signing, agreement, next);
    }

    /// <summary>Encodes the backup.</summary>
    public byte[] ToBytes() =>
        [.. Header, .. SigningKey.ToBytes(), .. AgreementKey.ToBytes(), .. Next?.SigningKey.ToBytes() ?? [], .. Next?.AgreementKey.ToBytes() ?? []];

    /// <summary>Decodes a backup written by <see cref="ToBase64Url"/>.</summary>
    /// <exception cref="MessageFormatException">The text is invalid.</exception>
    /// <exception cref="UnsupportedSuiteException">The identity's suite is unknown.</exception>
    public static PasswordProtectedIdentity FromBase64Url(string text) => FromBytes(ProtectionFormat.DecodeBase64Url(text));

    /// <summary>The base64url encoding of <see cref="ToBytes"/>.</summary>
    public string ToBase64Url() => Base64Url.EncodeToString(ToBytes());

    internal static byte[] BuildHeader(PublicIdentity identity, int iterations, ReadOnlySpan<byte> salt, PublicIdentity? nextKeys = null)
    {
        Span<byte> count = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(count, iterations);
        byte[] next = [];
        if (nextKeys is not null)
        {
            byte[] encoded = nextKeys.ToBytes();
            next = [(byte)(encoded.Length >> 8), (byte)encoded.Length, .. encoded];
        }

        return [.. ProtectionFormat.HeaderStart(ProtectionFormat.KindPassword, identity), ProtectionFormat.KdfPbkdf2Sha256, .. count, .. salt, .. next];
    }
}

/// <summary>A rotatable identity's next keys in its password backup: their public half and the two wrapped private keys.</summary>
internal sealed record WrappedNextKeys(PublicIdentity PublicKeys, WrappedKey SigningKey, WrappedKey AgreementKey);

/// <summary>One <c>wrapKey</c> result: <c>IV (12) || length (2) || wrapKey output</c>.</summary>
internal sealed record WrappedKey(byte[] Iv, byte[] Data)
{
    public byte[] ToBytes()
    {
        byte[] bytes = new byte[ProtectionFormat.IvLength + 2 + Data.Length];
        Iv.CopyTo(bytes, 0);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(ProtectionFormat.IvLength), checked((ushort)Data.Length));
        Data.CopyTo(bytes, ProtectionFormat.IvLength + 2);
        return bytes;
    }
}

/// <summary>Constants and parsing shared by the two blob formats (section 5.4 of docs/messaging-design.md).</summary>
internal static class ProtectionFormat
{
    public const byte Version = 0x01;
    public const byte KindPin = 0x01;
    public const byte KindPassword = 0x02;
    public const byte KdfPbkdf2Sha256 = 0x01;
    public const int SaltLength = 16;
    public const int IvLength = 12;
    public const int TagLength = 16;

    /// <summary>Two wrapped keys with the smallest possible wrapKey output (a tag and one byte).</summary>
    public const int MinWrappedPairLength = 2 * (IvLength + 2 + TagLength + 1);

    public static ReadOnlySpan<byte> SigningRole => "signing"u8;

    public static ReadOnlySpan<byte> AgreementRole => "agreement"u8;

    public static ReadOnlySpan<byte> NextSigningRole => "next-signing"u8;

    public static ReadOnlySpan<byte> NextAgreementRole => "next-agreement"u8;

    public static byte[] HeaderStart(byte kind, PublicIdentity identity)
    {
        byte[] encoded = identity.ToBytes();
        Span<byte> length = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)encoded.Length));
        return [Version, kind, .. length, .. encoded];
    }

    public static byte[] DecodeBase64Url(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        try
        {
            return Base64Url.DecodeFromChars(text);
        }
        catch (FormatException ex)
        {
            throw new MessageFormatException("The text is not valid base64url.", ex);
        }
    }

    /// <summary>Parses <c>wrapped signing key || wrapped agreement key</c>, with nothing after it.</summary>
    public static (WrappedKey Signing, WrappedKey Agreement) ParseWrappedPair(ReadOnlySpan<byte> data)
    {
        var reader = new Reader(data);
        WrappedKey signing = reader.ReadWrappedKey();
        WrappedKey agreement = reader.ReadWrappedKey();
        reader.EnsureEnd();
        return (signing, agreement);
    }

    public ref struct Reader(ReadOnlySpan<byte> data)
    {
        private ReadOnlySpan<byte> rest = data;

        public ReadOnlySpan<byte> Read(int length)
        {
            if (rest.Length < length)
            {
                throw new MessageFormatException("The protected identity is truncated.");
            }

            ReadOnlySpan<byte> value = rest[..length];
            rest = rest[length..];
            return value;
        }

        public ReadOnlySpan<byte> ReadRest()
        {
            ReadOnlySpan<byte> value = rest;
            rest = default;
            return value;
        }

        public readonly void EnsureEnd()
        {
            if (!rest.IsEmpty)
            {
                throw new MessageFormatException("The protected identity has unexpected data at the end.");
            }
        }

        public PublicIdentity ReadHeaderStart(byte expectedKind)
        {
            ReadOnlySpan<byte> start = Read(2);
            if (start[0] != Version)
            {
                throw new MessageFormatException($"Unknown protected identity version 0x{start[0]:x2}.");
            }

            if (start[1] != expectedKind)
            {
                throw new MessageFormatException(start[1] is KindPin or KindPassword
                    ? "The data is the other kind of protected identity."
                    : $"Unknown protected identity kind 0x{start[1]:x2}.");
            }

            int length = BinaryPrimitives.ReadUInt16BigEndian(Read(2));
            return PublicIdentity.FromBytes(Read(length));
        }

        /// <summary>Reads the iteration count and checks it is within bounds before any PBKDF2 runs.</summary>
        public int ReadIterations()
        {
            uint iterations = BinaryPrimitives.ReadUInt32BigEndian(Read(4));
            if (iterations is < IdentityProtectionOptions.MinIterations or > IdentityProtectionOptions.MaxIterations)
            {
                throw new MessageFormatException(
                    $"The PBKDF2 iteration count {iterations} is outside {IdentityProtectionOptions.MinIterations:N0} to {IdentityProtectionOptions.MaxIterations:N0}.");
            }

            return (int)iterations;
        }

        public WrappedKey ReadWrappedKey()
        {
            byte[] iv = Read(IvLength).ToArray();
            int length = BinaryPrimitives.ReadUInt16BigEndian(Read(2));
            if (length <= TagLength)
            {
                throw new MessageFormatException("A wrapped key is too short.");
            }

            return new WrappedKey(iv, Read(length).ToArray());
        }
    }
}

/// <summary>Settings for <see cref="IdentityProtector"/>.</summary>
public sealed class IdentityProtectionOptions
{
    /// <summary>
    /// The lowest PBKDF2 iteration count accepted, in options and in blobs: 100,000. Blobs are checked before PBKDF2
    /// runs, because the count is not authenticated until after the key has been derived.
    /// </summary>
    public const int MinIterations = 100_000;

    /// <summary>
    /// The highest PBKDF2 iteration count accepted, in options and in blobs: 10,000,000. Stops a tampered blob from
    /// making the browser spend unbounded time deriving a key.
    /// </summary>
    public const int MaxIterations = 10_000_000;

    /// <summary>Wrong PINs allowed before the device key is deleted. Default 10.</summary>
    public int MaxPinAttempts { get; set; } = 10;

    /// <summary>The shortest PIN accepted by <see cref="IIdentityProtector.ProtectWithPinAsync"/>. Default 6.</summary>
    public int MinPinLength { get; set; } = 6;

    /// <summary>PBKDF2-SHA-256 iterations for the PIN layer. Default 600,000; must be from <see cref="MinIterations"/> to <see cref="MaxIterations"/>.</summary>
    public int PinIterations { get; set; } = 600_000;

    /// <summary>PBKDF2-SHA-256 iterations for password backups. Default 600,000; must be from <see cref="MinIterations"/> to <see cref="MaxIterations"/>.</summary>
    public int PasswordIterations { get; set; } = 600_000;
}
