using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.Messaging.Protection;

/// <summary>The default <see cref="IIdentityProtector"/>. Registered by <c>services.AddSecureMessaging()</c>.</summary>
/// <remarks>
/// PINs and passwords are used as the UTF-8 bytes of the string exactly as given: no trimming or Unicode
/// normalization. If users may type the same password on devices that compose characters differently, normalize it
/// before calling.
/// </remarks>
public sealed class IdentityProtector : IIdentityProtector
{
    private const int KeyBits = 256;

    private readonly ICrypto crypto;
    private readonly ISubtleCrypto subtle;
    private readonly IDeviceKeyStore deviceKeys;
    private readonly IdentityProtectionOptions options;

    /// <summary>Creates a protector.</summary>
    /// <param name="crypto">The browser's <c>crypto</c>.</param>
    /// <param name="deviceKeys">Where device keys are kept.</param>
    /// <param name="options">The options.</param>
    /// <exception cref="ArgumentException">The options are invalid.</exception>
    public IdentityProtector(ICrypto crypto, IDeviceKeyStore deviceKeys, IOptions<IdentityProtectionOptions> options)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        ArgumentNullException.ThrowIfNull(deviceKeys);
        ArgumentNullException.ThrowIfNull(options);
        this.crypto = crypto;
        subtle = crypto.Subtle;
        this.deviceKeys = deviceKeys;
        this.options = options.Value;
        Validate(this.options);
    }

    /// <inheritdoc/>
    public async Task<PinProtectedIdentity> ProtectWithPinAsync(PrivateIdentity identity, string pin)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(pin);
        if (pin.Length < options.MinPinLength)
        {
            throw new ArgumentException($"The PIN must be at least {options.MinPinLength} characters.", nameof(pin));
        }

        EnsureWrappable(identity);
        int iterations = options.PinIterations;
        using CryptoKey pinKey = await ImportSecretAsync(pin).ConfigureAwait(false);
        byte[] salt = Random(ProtectionFormat.SaltLength);

        Guid deviceKeyId = await deviceKeys.CreateAsync().ConfigureAwait(false);
        try
        {
            using CryptoKey deviceKey = await deviceKeys.GetAsync(deviceKeyId).ConfigureAwait(false)
                ?? throw new DeviceKeyNotFoundException("The new device key could not be read back from the device key store.");
            byte[] header = PinProtectedIdentity.BuildHeader(identity.PublicIdentity, deviceKeyId, iterations, salt);
            using CryptoKey kek = await DeriveKekAsync(pinKey, salt, iterations).ConfigureAwait(false);
            (WrappedKey signing, WrappedKey agreement) = await WrapIdentityAsync(identity, kek, header).ConfigureAwait(false);

            byte[] inner = [.. signing.ToBytes(), .. agreement.ToBytes()];
            byte[] outerIv = Random(ProtectionFormat.IvLength);
            byte[] outer = await subtle.EncryptAsync(new AesGcmParams(outerIv) { AdditionalData = header }, deviceKey, inner).ConfigureAwait(false);
            return new PinProtectedIdentity(identity.PublicIdentity, deviceKeyId, iterations, salt, outerIv, outer);
        }
        catch
        {
            await deviceKeys.DeleteAsync(deviceKeyId).ConfigureAwait(false);
            throw;
        }
    }

    /// <inheritdoc/>
    public async Task<PrivateIdentity> UnlockWithPinAsync(PinProtectedIdentity protectedIdentity, string pin, bool extractable = false)
    {
        ArgumentNullException.ThrowIfNull(protectedIdentity);
        ArgumentException.ThrowIfNullOrEmpty(pin);

        Guid id = protectedIdentity.DeviceKeyId;
        byte[] inner;
        using (CryptoKey deviceKey = await deviceKeys.GetAsync(id).ConfigureAwait(false)
            ?? throw new DeviceKeyNotFoundException("The identity's device key is not on this device. Restore it from the password backup."))
        {
            try
            {
                var outer = new AesGcmParams(protectedIdentity.OuterIv) { AdditionalData = protectedIdentity.Header };
                inner = await subtle.DecryptAsync(outer, deviceKey, protectedIdentity.OuterCiphertext).ConfigureAwait(false);
            }
            catch (WebCryptoException ex)
            {
                // Checked with the device key alone, so it says nothing about the PIN and isn't counted as an attempt.
                throw new MessageAuthenticationException("The PIN-protected identity has been changed.", ex);
            }
        }

        (WrappedKey signing, WrappedKey agreement) = ProtectionFormat.ParseWrappedPair(inner);
        using CryptoKey pinKey = await ImportSecretAsync(pin).ConfigureAwait(false);
        using CryptoKey kek = await DeriveKekAsync(pinKey, protectedIdentity.Salt, protectedIdentity.Iterations).ConfigureAwait(false);

        PrivateIdentity identity;
        try
        {
            identity = await UnwrapIdentityAsync(protectedIdentity.PublicIdentity, kek, protectedIdentity.Header, signing, agreement, extractable).ConfigureAwait(false);
        }
        catch (WebCryptoException ex) when (ex.Name == "OperationError")
        {
            int failures = await deviceKeys.RecordFailedAttemptAsync(id).ConfigureAwait(false);
            if (failures >= options.MaxPinAttempts)
            {
                await deviceKeys.DeleteAsync(id).ConfigureAwait(false);
                throw new PinAttemptsExceededException(
                    $"The PIN was wrong {failures} times, so this device's key has been deleted. Restore the identity from the password backup.", ex);
            }

            throw new IncorrectPinException("The PIN is wrong.", ex) { RemainingAttempts = options.MaxPinAttempts - failures };
        }

        await deviceKeys.ResetFailedAttemptsAsync(id).ConfigureAwait(false);
        return identity;
    }

    /// <inheritdoc/>
    public async Task<PasswordProtectedIdentity> CreateBackupAsync(PrivateIdentity identity, string password)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentException.ThrowIfNullOrEmpty(password);
        EnsureWrappable(identity);
        NextKeys? next = null;
        if (identity.PublicIdentity.IsRotatable)
        {
            // Without them the backup could never rotate the identity again, and it is their only home.
            next = identity.Next ?? throw new InvalidOperationException(
                "This rotatable identity doesn't hold its next keys (it was unlocked with a PIN), so a backup of it couldn't rotate. "
                + "Keep the existing backup, or make the new one from the identity restored from it.");
            if (!next.SigningKey.Extractable || !next.AgreementKey.Extractable)
            {
                throw new InvalidOperationException("The identity's next keys are not extractable, so they can't be wrapped.");
            }
        }

        int iterations = options.PasswordIterations;
        using CryptoKey passwordKey = await ImportSecretAsync(password).ConfigureAwait(false);
        byte[] salt = Random(ProtectionFormat.SaltLength);
        byte[] header = PasswordProtectedIdentity.BuildHeader(identity.PublicIdentity, iterations, salt, next?.PublicKeys);
        using CryptoKey kek = await DeriveKekAsync(passwordKey, salt, iterations).ConfigureAwait(false);
        (WrappedKey signing, WrappedKey agreement) = await WrapIdentityAsync(identity, kek, header).ConfigureAwait(false);
        WrappedNextKeys? wrappedNext = null;
        if (next is not null)
        {
            wrappedNext = new WrappedNextKeys(
                next.PublicKeys,
                await WrapAsync(next.SigningKey, kek, header, ProtectionFormat.NextSigningRole.ToArray()).ConfigureAwait(false),
                await WrapAsync(next.AgreementKey, kek, header, ProtectionFormat.NextAgreementRole.ToArray()).ConfigureAwait(false));
        }

        return new PasswordProtectedIdentity(identity.PublicIdentity, iterations, salt, signing, agreement, wrappedNext);
    }

    /// <inheritdoc/>
    public async Task<PrivateIdentity> RestoreBackupAsync(PasswordProtectedIdentity backup, string password, bool extractable = false)
    {
        ArgumentNullException.ThrowIfNull(backup);
        ArgumentException.ThrowIfNullOrEmpty(password);

        using CryptoKey passwordKey = await ImportSecretAsync(password).ConfigureAwait(false);
        using CryptoKey kek = await DeriveKekAsync(passwordKey, backup.Salt, backup.Iterations).ConfigureAwait(false);
        try
        {
            NextKeys? next = null;
            if (backup.Next is { } wrapped)
            {
                CipherSuite suite = backup.PublicIdentity.Suite;
                CryptoKey nextSigning = await UnwrapAsync(
                    wrapped.SigningKey, kek, backup.Header, ProtectionFormat.NextSigningRole.ToArray(), suite.SigningKeyImport, extractable, KeyUsages.Sign).ConfigureAwait(false);
                try
                {
                    CryptoKey nextAgreement = await UnwrapAsync(
                        wrapped.AgreementKey, kek, backup.Header, ProtectionFormat.NextAgreementRole.ToArray(), suite.AgreementKeyImport, extractable, KeyUsages.DeriveBits).ConfigureAwait(false);
                    next = new NextKeys(wrapped.PublicKeys, nextSigning, nextAgreement);
                }
                catch
                {
                    nextSigning.Dispose();
                    throw;
                }
            }

            try
            {
                return await UnwrapIdentityAsync(backup.PublicIdentity, kek, backup.Header, backup.SigningKey, backup.AgreementKey, extractable, next).ConfigureAwait(false);
            }
            catch
            {
                next?.Dispose();
                throw;
            }
        }
        catch (WebCryptoException ex) when (ex.Name == "OperationError")
        {
            throw new IncorrectPasswordException("The password is wrong, or the backup has been changed.", ex);
        }
    }

    /// <inheritdoc/>
    public async Task ForgetDeviceAsync(PinProtectedIdentity protectedIdentity)
    {
        ArgumentNullException.ThrowIfNull(protectedIdentity);
        await deviceKeys.DeleteAsync(protectedIdentity.DeviceKeyId).ConfigureAwait(false);
    }

    internal static void Validate(IdentityProtectionOptions options)
    {
        if (options.MaxPinAttempts < 1)
        {
            throw new ArgumentException($"{nameof(IdentityProtectionOptions.MaxPinAttempts)} must be at least 1.", nameof(options));
        }

        if (options.MinPinLength < 1)
        {
            throw new ArgumentException($"{nameof(IdentityProtectionOptions.MinPinLength)} must be at least 1.", nameof(options));
        }

        foreach ((string name, int value) in new[]
        {
            (nameof(IdentityProtectionOptions.PinIterations), options.PinIterations),
            (nameof(IdentityProtectionOptions.PasswordIterations), options.PasswordIterations),
        })
        {
            if (value is < IdentityProtectionOptions.MinIterations or > IdentityProtectionOptions.MaxIterations)
            {
                throw new ArgumentException(
                    $"{name} must be from {IdentityProtectionOptions.MinIterations:N0} to {IdentityProtectionOptions.MaxIterations:N0}.", nameof(options));
            }
        }
    }

    private static void EnsureWrappable(PrivateIdentity identity)
    {
        if (!identity.Extractable)
        {
            throw new InvalidOperationException(
                "The identity's keys are not extractable, so they can't be wrapped. Create, unlock or restore it with extractable: true.");
        }

    }

    private byte[] Random(int length)
    {
        // Called after a crypto.subtle call, which loads the JavaScript module the synchronous call needs.
        byte[] bytes = new byte[length];
        crypto.GetRandomValues(bytes);
        return bytes;
    }

    private async Task<CryptoKey> ImportSecretAsync(string secret)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(secret);
        try
        {
            return await subtle.ImportKeyAsync(KeyFormat.Raw, bytes, NamedAlgorithm.Pbkdf2, false, KeyUsages.DeriveKey).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private Task<CryptoKey> DeriveKekAsync(CryptoKey secret, ReadOnlyMemory<byte> salt, int iterations) =>
        subtle.DeriveKeyAsync(
            new Pbkdf2Params(DigestAlgorithm.Sha256, salt, iterations),
            secret,
            AesKeyGenParams.AesGcm(KeyBits),
            false,
            KeyUsages.WrapKey | KeyUsages.UnwrapKey);

    private async Task<(WrappedKey Signing, WrappedKey Agreement)> WrapIdentityAsync(PrivateIdentity identity, CryptoKey kek, byte[] header)
    {
        WrappedKey signing = await WrapAsync(identity.SigningKey, kek, header, ProtectionFormat.SigningRole.ToArray()).ConfigureAwait(false);
        WrappedKey agreement = await WrapAsync(identity.AgreementKey, kek, header, ProtectionFormat.AgreementRole.ToArray()).ConfigureAwait(false);
        return (signing, agreement);
    }

    private async Task<WrappedKey> WrapAsync(CryptoKey key, CryptoKey kek, byte[] header, byte[] role)
    {
        byte[] iv = Random(ProtectionFormat.IvLength);
        var parameters = new AesGcmParams(iv) { AdditionalData = (byte[])[.. header, .. role] };
        byte[] wrapped = await subtle.WrapKeyAsync(KeyFormat.Pkcs8, key, kek, parameters).ConfigureAwait(false);
        return new WrappedKey(iv, wrapped);
    }

    private async Task<PrivateIdentity> UnwrapIdentityAsync(
        PublicIdentity identity, CryptoKey kek, byte[] header, WrappedKey signing, WrappedKey agreement, bool extractable, NextKeys? next = null)
    {
        CryptoKey signingKey = await UnwrapAsync(signing, kek, header, ProtectionFormat.SigningRole.ToArray(), identity.Suite.SigningKeyImport, extractable, KeyUsages.Sign).ConfigureAwait(false);
        try
        {
            CryptoKey agreementKey = await UnwrapAsync(agreement, kek, header, ProtectionFormat.AgreementRole.ToArray(), identity.Suite.AgreementKeyImport, extractable, KeyUsages.DeriveBits).ConfigureAwait(false);
            return new PrivateIdentity(identity, signingKey, agreementKey, extractable, next);
        }
        catch
        {
            signingKey.Dispose();
            throw;
        }
    }

    private Task<CryptoKey> UnwrapAsync(WrappedKey wrapped, CryptoKey kek, byte[] header, byte[] role, IKeyImportAlgorithm algorithm, bool extractable, KeyUsages usages) =>
        subtle.UnwrapKeyAsync(
            KeyFormat.Pkcs8,
            wrapped.Data,
            kek,
            new AesGcmParams(wrapped.Iv) { AdditionalData = (byte[])[.. header, .. role] },
            algorithm,
            extractable,
            usages);
}
