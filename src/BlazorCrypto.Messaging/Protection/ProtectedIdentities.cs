namespace BlazorCrypto.Messaging.Protection;

/// <summary>
/// An identity wrapped with a PIN and a device key (section 5.2 of docs/messaging-design.md). Kept on the device
/// that created it, through <see cref="IIdentityStore"/>; it can't be unlocked anywhere else.
/// </summary>
public sealed class PinProtectedIdentity
{
    private PinProtectedIdentity()
    {
    }

    /// <summary>The identity's public half, readable without the PIN.</summary>
    public PublicIdentity PublicIdentity => throw new NotImplementedException();

    /// <summary>The ID of the device key in <see cref="IDeviceKeyStore"/>.</summary>
    public Guid DeviceKeyId => throw new NotImplementedException();

    /// <summary>Decodes a blob written by <see cref="ToBytes"/>.</summary>
    /// <exception cref="MessageFormatException">
    /// The data is invalid, or its iteration count is outside <see cref="IdentityProtectionOptions.MinIterations"/> to
    /// <see cref="IdentityProtectionOptions.MaxIterations"/>.
    /// </exception>
    public static PinProtectedIdentity FromBytes(ReadOnlySpan<byte> data) => throw new NotImplementedException();

    /// <summary>Encodes the blob.</summary>
    public byte[] ToBytes() => throw new NotImplementedException();

    /// <summary>Decodes a blob written by <see cref="ToBase64Url"/>.</summary>
    /// <exception cref="MessageFormatException">The text is invalid.</exception>
    public static PinProtectedIdentity FromBase64Url(string text) => throw new NotImplementedException();

    /// <summary>The base64url encoding of <see cref="ToBytes"/>.</summary>
    public string ToBase64Url() => throw new NotImplementedException();
}

/// <summary>
/// An identity wrapped with a password (section 5.3 of docs/messaging-design.md), for the app to store on its server
/// so the user can restore the identity on other devices.
/// </summary>
public sealed class PasswordProtectedIdentity
{
    private PasswordProtectedIdentity()
    {
    }

    /// <summary>The identity's public half, readable without the password.</summary>
    public PublicIdentity PublicIdentity => throw new NotImplementedException();

    /// <summary>The PBKDF2 iteration count the backup was made with.</summary>
    public int Iterations => throw new NotImplementedException();

    /// <summary>Decodes a backup written by <see cref="ToBytes"/>.</summary>
    /// <exception cref="MessageFormatException">
    /// The data is invalid, or its iteration count is outside <see cref="IdentityProtectionOptions.MinIterations"/> to
    /// <see cref="IdentityProtectionOptions.MaxIterations"/>.
    /// </exception>
    public static PasswordProtectedIdentity FromBytes(ReadOnlySpan<byte> data) => throw new NotImplementedException();

    /// <summary>Encodes the backup.</summary>
    public byte[] ToBytes() => throw new NotImplementedException();

    /// <summary>Decodes a backup written by <see cref="ToBase64Url"/>.</summary>
    /// <exception cref="MessageFormatException">The text is invalid.</exception>
    public static PasswordProtectedIdentity FromBase64Url(string text) => throw new NotImplementedException();

    /// <summary>The base64url encoding of <see cref="ToBytes"/>.</summary>
    public string ToBase64Url() => throw new NotImplementedException();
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
