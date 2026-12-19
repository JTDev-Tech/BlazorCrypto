using Microsoft.Extensions.Options;

namespace BlazorCrypto.Messaging.Protection;

/// <summary>The default <see cref="IIdentityProtector"/>. Registered by <c>services.AddSecureMessaging()</c>.</summary>
public sealed class IdentityProtector : IIdentityProtector
{
    /// <summary>Creates a protector.</summary>
    /// <param name="crypto">The browser's <c>crypto</c>.</param>
    /// <param name="deviceKeys">Where device keys are kept.</param>
    /// <param name="options">The options.</param>
    public IdentityProtector(ICrypto crypto, IDeviceKeyStore deviceKeys, IOptions<IdentityProtectionOptions> options)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        ArgumentNullException.ThrowIfNull(deviceKeys);
        ArgumentNullException.ThrowIfNull(options);
        Crypto = crypto;
        DeviceKeys = deviceKeys;
        Options = options.Value;
    }

    internal ICrypto Crypto { get; }

    internal IDeviceKeyStore DeviceKeys { get; }

    internal IdentityProtectionOptions Options { get; }

    /// <inheritdoc/>
    public Task<PinProtectedIdentity> ProtectWithPinAsync(PrivateIdentity identity, string pin) => throw new NotImplementedException();

    /// <inheritdoc/>
    public Task<PrivateIdentity> UnlockWithPinAsync(PinProtectedIdentity protectedIdentity, string pin, bool extractable = false) =>
        throw new NotImplementedException();

    /// <inheritdoc/>
    public Task<PasswordProtectedIdentity> CreateBackupAsync(PrivateIdentity identity, string password) => throw new NotImplementedException();

    /// <inheritdoc/>
    public Task<PrivateIdentity> RestoreBackupAsync(PasswordProtectedIdentity backup, string password, bool extractable = false) =>
        throw new NotImplementedException();

    /// <inheritdoc/>
    public Task ForgetDeviceAsync(PinProtectedIdentity protectedIdentity) => throw new NotImplementedException();
}
