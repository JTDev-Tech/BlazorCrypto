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
    /// <exception cref="MessageFormatException">The data is invalid.</exception>
    public static PinProtectedIdentity FromBytes(ReadOnlySpan<byte> data) => throw new NotImplementedException();

    /// <summary>Encodes the blob.</summary>
    public byte[] ToBytes() => throw new NotImplementedException();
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
    /// <exception cref="MessageFormatException">The data is invalid.</exception>
    public static PasswordProtectedIdentity FromBytes(ReadOnlySpan<byte> data) => throw new NotImplementedException();

    /// <summary>Encodes the backup.</summary>
    public byte[] ToBytes() => throw new NotImplementedException();
}

/// <summary>Settings for <see cref="IdentityProtector"/>.</summary>
public sealed class IdentityProtectionOptions
{
    /// <summary>Wrong PINs allowed before the device key is deleted. Default 10.</summary>
    public int MaxPinAttempts { get; set; } = 10;

    /// <summary>The shortest PIN accepted by <see cref="IIdentityProtector.ProtectWithPinAsync"/>. Default 6.</summary>
    public int MinPinLength { get; set; } = 6;

    /// <summary>PBKDF2-SHA-256 iterations for the PIN layer. Default 600,000.</summary>
    public int PinIterations { get; set; } = 600_000;

    /// <summary>PBKDF2-SHA-256 iterations for password backups. Default 600,000.</summary>
    public int PasswordIterations { get; set; } = 600_000;
}
