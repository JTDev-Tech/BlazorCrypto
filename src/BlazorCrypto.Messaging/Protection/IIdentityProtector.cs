namespace BlazorCrypto.Messaging.Protection;

/// <summary>
/// Wraps identities so they can be stored: with a PIN and this device's device key for the copy kept on the device,
/// and with a password for the backup the app keeps on its server. See section 5 of docs/messaging-design.md.
/// </summary>
/// <remarks>
/// The app must make sure the server never learns the password used for <see cref="CreateBackupAsync"/>: with it,
/// the server could unwrap the backup. Use a separate backup passphrase, or derive the login secret separately.
/// </remarks>
public interface IIdentityProtector
{
    /// <summary>
    /// Wraps an identity with <paramref name="pin"/> and a new device key. When this replaces an older blob (a PIN
    /// change), call <see cref="ForgetDeviceAsync"/> on the old one to delete its device key.
    /// </summary>
    /// <param name="identity">An <see cref="PrivateIdentity.Extractable"/> identity.</param>
    /// <param name="pin">The PIN, at least <see cref="IdentityProtectionOptions.MinPinLength"/> characters.</param>
    /// <exception cref="InvalidOperationException">The identity is not extractable.</exception>
    /// <exception cref="ArgumentException">The PIN is too short.</exception>
    Task<PinProtectedIdentity> ProtectWithPinAsync(PrivateIdentity identity, string pin);

    /// <summary>Unwraps a PIN-protected identity on the device that created it.</summary>
    /// <param name="protectedIdentity">The blob.</param>
    /// <param name="pin">The PIN.</param>
    /// <param name="extractable">
    /// Whether the unwrapped keys can be wrapped again, e.g. to change the PIN or make a backup. Leave
    /// <see langword="false"/> for everyday use.
    /// </param>
    /// <exception cref="IncorrectPinException">The PIN is wrong.</exception>
    /// <exception cref="MessageAuthenticationException">The blob has been changed. Not counted as a wrong PIN.</exception>
    /// <exception cref="ArgumentException">The PIN is empty.</exception>
    /// <exception cref="PinAttemptsExceededException">Too many wrong PINs; the device key has been deleted.</exception>
    /// <exception cref="DeviceKeyNotFoundException">The blob's device key is not on this device.</exception>
    Task<PrivateIdentity> UnlockWithPinAsync(PinProtectedIdentity protectedIdentity, string pin, bool extractable = false);

    /// <summary>Wraps an identity with a password, for the app to store on its server.</summary>
    /// <param name="identity">An <see cref="PrivateIdentity.Extractable"/> identity.</param>
    /// <param name="password">The backup password. The server must never see it.</param>
    /// <exception cref="InvalidOperationException">The identity is not extractable.</exception>
    Task<PasswordProtectedIdentity> CreateBackupAsync(PrivateIdentity identity, string password);

    /// <summary>Unwraps a password backup, on any device.</summary>
    /// <param name="backup">The backup from the server.</param>
    /// <param name="password">The backup password.</param>
    /// <param name="extractable">
    /// Whether the unwrapped keys can be wrapped again. Pass <see langword="true"/> on a new device, to protect the
    /// identity with a PIN there.
    /// </param>
    /// <exception cref="IncorrectPasswordException">The password is wrong.</exception>
    Task<PrivateIdentity> RestoreBackupAsync(PasswordProtectedIdentity backup, string password, bool extractable = false);

    /// <summary>Deletes the device key of a PIN-protected identity, making the blob permanently unusable (e.g. on sign-out).</summary>
    Task ForgetDeviceAsync(PinProtectedIdentity protectedIdentity);
}
