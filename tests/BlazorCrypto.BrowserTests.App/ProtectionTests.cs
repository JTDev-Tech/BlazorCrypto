using BlazorCrypto.Messaging;
using BlazorCrypto.Messaging.Protection;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.BrowserTests.App;

/// <summary>Key protection tests (PIN + device key, password backup) against real Web Crypto and IndexedDB.</summary>
internal sealed class ProtectionTests(ICrypto crypto, CipherSuite suite)
{
    private const string PinCode = "246810";
    private const string Password = "correct horse battery staple";
    private const int MaxAttempts = 3;

    // The lowest allowed iteration count keeps the many PBKDF2 runs below fast; one test uses the defaults.
    private static readonly IdentityProtectionOptions FastOptions = new()
    {
        PinIterations = IdentityProtectionOptions.MinIterations,
        PasswordIterations = IdentityProtectionOptions.MinIterations,
        MaxPinAttempts = MaxAttempts,
    };

    private readonly SecureMessenger messenger = new(crypto, Options.Create(new SecureMessagingOptions()));
    private readonly IndexedDbDeviceKeyStore store = new();
    private readonly IdentityProtector protector = Protector(crypto, new IndexedDbDeviceKeyStore());

    public IEnumerable<(string Name, Func<Task> Test)> All()
    {
        yield return ("IndexedDB device key store: create, count, reset, delete", DeviceKeyStore);
        yield return ("PIN: protect and unlock; the unlocked keys seal and open", PinRoundTrip);
        yield return ("PIN and password with the default 600,000 iterations", Defaults);
        yield return ("argument checks: extractability, PIN length, empty secrets", Arguments);
        yield return ("PIN: wrong PINs count down, a right PIN resets, the limit deletes the device key", AttemptLimit);
        yield return ("PIN: a blob can't be unlocked on another device or after ForgetDeviceAsync", OtherDevice);
        yield return ("PIN: every changed byte is rejected without counting as a wrong PIN", PinTampering);
        yield return ("password: back up, restore on a new device and protect with a new PIN", PasswordRoundTrip);
        yield return ("password: every changed byte and swapped keys are rejected", PasswordTampering);
        yield return ("changing the PIN and the password", ChangeSecrets);
    }

    private static IdentityProtector Protector(ICrypto crypto, IDeviceKeyStore store, IdentityProtectionOptions? options = null) =>
        new(crypto, store, Options.Create(options ?? FastOptions));

    private Task<PrivateIdentity> NewIdentityAsync() => messenger.CreateIdentityAsync(suite, extractable: true);

    /// <summary>Checks that <paramref name="unlocked"/> holds the private keys of <paramref name="expected"/>.</summary>
    private async Task CheckWorksAsync(PrivateIdentity unlocked, PublicIdentity expected)
    {
        Check.Equal(expected, unlocked.PublicIdentity, "public identity");
        using PrivateIdentity other = await messenger.CreateIdentityAsync(suite, extractable: false);

        // Agreement key: open a message sealed to the identity. Signing key: the other side verifies a reply.
        SealedMessage toIt = await messenger.SealAsync(new ChatMessage("to you"), MessagingJson.Default.ChatMessage, other, expected);
        OpenedMessage<ChatMessage> opened = await messenger.OpenAsync(toIt.Data, new Messaging.Serialization.JsonMessageSerializer<ChatMessage>(MessagingJson.Default.ChatMessage), unlocked, other.PublicIdentity);
        Check.Equal("to you", opened.Message.Text);

        SealedMessage fromIt = await messenger.SealAsync(new ChatMessage("from me"), MessagingJson.Default.ChatMessage, unlocked, other.PublicIdentity);
        OpenedMessage<ChatMessage> reply = await messenger.OpenAsync(fromIt.Data, new Messaging.Serialization.JsonMessageSerializer<ChatMessage>(MessagingJson.Default.ChatMessage), other, expected);
        Check.Equal("from me", reply.Message.Text);
    }

    private async Task DeviceKeyStore()
    {
        Guid id = await store.CreateAsync();
        using (CryptoKey key = (await store.GetAsync(id))!)
        {
            Check.True(key is not null, "The new device key should be readable.");
            Check.Equal("AES-GCM", key!.Algorithm.Name);
            Check.True(!key.Extractable, "Device keys must not be extractable.");
            Check.Equal(KeyUsages.Encrypt | KeyUsages.Decrypt, key.Usages);
        }

        Check.Equal(1, await store.RecordFailedAttemptAsync(id));
        Check.Equal(2, await store.RecordFailedAttemptAsync(id));
        await store.ResetFailedAttemptsAsync(id);
        Check.Equal(1, await store.RecordFailedAttemptAsync(id));

        await store.DeleteAsync(id);
        Check.True(await store.GetAsync(id) is null, "A deleted device key should be gone.");
        await Check.ThrowsAsync<DeviceKeyNotFoundException>(async () => await store.RecordFailedAttemptAsync(id));
        await store.DeleteAsync(id); // deleting twice is fine
        Check.True(await store.GetAsync(Guid.NewGuid()) is null, "An unknown ID has no key.");
    }

    private async Task PinRoundTrip()
    {
        using PrivateIdentity identity = await NewIdentityAsync();
        PinProtectedIdentity blob = await protector.ProtectWithPinAsync(identity, PinCode);
        Check.Equal(identity.PublicIdentity, blob.PublicIdentity);

        // Through storage: the app keeps the bytes.
        PinProtectedIdentity stored = PinProtectedIdentity.FromBase64Url(blob.ToBase64Url());
        using PrivateIdentity unlocked = await protector.UnlockWithPinAsync(stored, PinCode);
        Check.True(!unlocked.Extractable, "Unlocked keys are not extractable by default.");
        await CheckWorksAsync(unlocked, identity.PublicIdentity);

        // A non-extractable identity can't be wrapped again.
        await Check.ThrowsAsync<InvalidOperationException>(() => protector.ProtectWithPinAsync(unlocked, PinCode));
        using PrivateIdentity extractable = await protector.UnlockWithPinAsync(stored, PinCode, extractable: true);
        Check.True(extractable.Extractable, "extractable: true");
        await protector.ForgetDeviceAsync(blob);
    }

    private async Task Defaults()
    {
        IdentityProtector defaults = Protector(crypto, store, new IdentityProtectionOptions());
        using PrivateIdentity identity = await NewIdentityAsync();

        PinProtectedIdentity blob = await defaults.ProtectWithPinAsync(identity, PinCode);
        using PrivateIdentity unlocked = await defaults.UnlockWithPinAsync(blob, PinCode);
        Check.Equal(identity.PublicIdentity, unlocked.PublicIdentity);
        await defaults.ForgetDeviceAsync(blob);

        PasswordProtectedIdentity backup = await defaults.CreateBackupAsync(identity, Password);
        Check.Equal(600_000, backup.Iterations, "default iterations");
        using PrivateIdentity restored = await defaults.RestoreBackupAsync(backup, Password);
        await CheckWorksAsync(restored, identity.PublicIdentity);
    }

    private async Task Arguments()
    {
        using PrivateIdentity identity = await NewIdentityAsync();
        using PrivateIdentity locked = await messenger.CreateIdentityAsync(suite, extractable: false);
        await Check.ThrowsAsync<InvalidOperationException>(() => protector.ProtectWithPinAsync(locked, PinCode));
        await Check.ThrowsAsync<InvalidOperationException>(() => protector.CreateBackupAsync(locked, Password));
        await Check.ThrowsAsync<ArgumentException>(() => protector.ProtectWithPinAsync(identity, "12345"));
        await Check.ThrowsAsync<ArgumentException>(() => protector.CreateBackupAsync(identity, ""));

        PinProtectedIdentity blob = await protector.ProtectWithPinAsync(identity, PinCode);
        await Check.ThrowsAsync<ArgumentException>(() => protector.UnlockWithPinAsync(blob, ""));
        PasswordProtectedIdentity backup = await protector.CreateBackupAsync(identity, Password);
        await Check.ThrowsAsync<ArgumentException>(() => protector.RestoreBackupAsync(backup, ""));
        await protector.ForgetDeviceAsync(blob);
    }

    private async Task AttemptLimit()
    {
        using PrivateIdentity identity = await NewIdentityAsync();
        PinProtectedIdentity blob = await protector.ProtectWithPinAsync(identity, PinCode);

        IncorrectPinException first = await Check.ThrowsAsync<IncorrectPinException>(() => protector.UnlockWithPinAsync(blob, "000000"));
        Check.Equal(MaxAttempts - 1, first.RemainingAttempts, "remaining after one wrong PIN");
        IncorrectPinException second = await Check.ThrowsAsync<IncorrectPinException>(() => protector.UnlockWithPinAsync(blob, "1234567"));
        Check.Equal(MaxAttempts - 2, second.RemainingAttempts, "remaining after two wrong PINs");

        // The right PIN resets the count.
        using (await protector.UnlockWithPinAsync(blob, PinCode))
        {
        }

        Check.Equal(MaxAttempts - 1, (await Check.ThrowsAsync<IncorrectPinException>(() => protector.UnlockWithPinAsync(blob, "000000"))).RemainingAttempts, "remaining after a reset");
        await Check.ThrowsAsync<IncorrectPinException>(() => protector.UnlockWithPinAsync(blob, "000000"));
        await Check.ThrowsAsync<PinAttemptsExceededException>(() => protector.UnlockWithPinAsync(blob, "000000"));

        // The device key is gone: even the right PIN fails now.
        await Check.ThrowsAsync<DeviceKeyNotFoundException>(() => protector.UnlockWithPinAsync(blob, PinCode));
        Check.True(await store.GetAsync(blob.DeviceKeyId) is null, "The device key should have been deleted.");
    }

    private async Task OtherDevice()
    {
        using PrivateIdentity identity = await NewIdentityAsync();
        PinProtectedIdentity blob = await protector.ProtectWithPinAsync(identity, PinCode);

        // Another device has its own device keys.
        IdentityProtector otherDevice = Protector(crypto, new MemoryDeviceKeyStore(crypto.Subtle));
        await Check.ThrowsAsync<DeviceKeyNotFoundException>(() => otherDevice.UnlockWithPinAsync(blob, PinCode));

        await protector.ForgetDeviceAsync(blob);
        await Check.ThrowsAsync<DeviceKeyNotFoundException>(() => protector.UnlockWithPinAsync(blob, PinCode));
    }

    private async Task PinTampering()
    {
        using PrivateIdentity identity = await NewIdentityAsync();
        PinProtectedIdentity blob = await protector.ProtectWithPinAsync(identity, PinCode);
        byte[] data = blob.ToBytes();
        int deviceKeyOffset = 4 + identity.PublicIdentity.ToBytes().Length;
        int saltOffset = deviceKeyOffset + 16 + 4;

        for (int i = 0; i < data.Length; i++)
        {
            byte[] changed = (byte[])data.Clone();
            changed[i] ^= 0x01;
            Exception ex = await Check.ThrowsAsync<SecureMessagingException>(async () =>
                await protector.UnlockWithPinAsync(PinProtectedIdentity.FromBytes(changed), PinCode));
            Check.True(
                ex is MessageFormatException or UnsupportedSuiteException or MessageAuthenticationException or DeviceKeyNotFoundException,
                $"byte {i}: unexpected {ex.GetType().Name}");
            if (i >= deviceKeyOffset && i < deviceKeyOffset + 16)
            {
                Check.Equal(typeof(DeviceKeyNotFoundException), ex.GetType(), $"device key ID byte {i}");
            }
            else if (i >= saltOffset)
            {
                Check.Equal(typeof(MessageAuthenticationException), ex.GetType(), $"salt, IV or ciphertext byte {i}");
            }
        }

        // None of that counted as a wrong PIN.
        Check.Equal(MaxAttempts - 1, (await Check.ThrowsAsync<IncorrectPinException>(() => protector.UnlockWithPinAsync(blob, "000000"))).RemainingAttempts, "remaining");
        using (await protector.UnlockWithPinAsync(blob, PinCode))
        {
        }

        await protector.ForgetDeviceAsync(blob);
    }

    private async Task PasswordRoundTrip()
    {
        using PrivateIdentity identity = await NewIdentityAsync();
        PasswordProtectedIdentity backup = await protector.CreateBackupAsync(identity, Password);
        Check.Equal(identity.PublicIdentity, backup.PublicIdentity);
        Check.Equal(IdentityProtectionOptions.MinIterations, backup.Iterations);

        // The server keeps the bytes; a new device downloads them.
        PasswordProtectedIdentity downloaded = PasswordProtectedIdentity.FromBytes(backup.ToBytes());
        await Check.ThrowsAsync<IncorrectPasswordException>(() => protector.RestoreBackupAsync(downloaded, "wrong password"));

        var newDeviceStore = new MemoryDeviceKeyStore(crypto.Subtle);
        IdentityProtector newDevice = Protector(crypto, newDeviceStore);
        using PrivateIdentity restored = await newDevice.RestoreBackupAsync(downloaded, Password, extractable: true);
        await CheckWorksAsync(restored, identity.PublicIdentity);

        PinProtectedIdentity local = await newDevice.ProtectWithPinAsync(restored, "135790");
        using PrivateIdentity unlocked = await newDevice.UnlockWithPinAsync(local, "135790");
        await CheckWorksAsync(unlocked, identity.PublicIdentity);
        Check.Equal(1, newDeviceStore.Count, "device keys on the new device");
    }

    private async Task PasswordTampering()
    {
        using PrivateIdentity identity = await NewIdentityAsync();
        byte[] data = (await protector.CreateBackupAsync(identity, Password)).ToBytes();
        int saltOffset = 4 + identity.PublicIdentity.ToBytes().Length + 1 + 4;
        int keysOffset = saltOffset + 16;
        int firstLength = (data[keysOffset + 12] << 8) | data[keysOffset + 13];
        int secondLengthOffset = keysOffset + 12 + 2 + firstLength + 12;

        for (int i = 0; i < data.Length; i++)
        {
            byte[] changed = (byte[])data.Clone();
            changed[i] ^= 0x01;
            Exception ex = await Check.ThrowsAsync<SecureMessagingException>(async () =>
                await protector.RestoreBackupAsync(PasswordProtectedIdentity.FromBytes(changed), Password));
            Check.True(
                ex is MessageFormatException or UnsupportedSuiteException or IncorrectPasswordException,
                $"byte {i}: unexpected {ex.GetType().Name}");
            bool isLengthByte = i == keysOffset + 12 || i == keysOffset + 13 || i == secondLengthOffset || i == secondLengthOffset + 1;
            if (i >= saltOffset && !isLengthByte)
            {
                Check.Equal(typeof(IncorrectPasswordException), ex.GetType(), $"salt or wrapped key byte {i}");
            }
        }

        // Swapping the two wrapped keys fails too: each is bound to its role.
        int wrappedLength = 12 + 2 + firstLength;
        byte[] swapped = [.. data[..keysOffset], .. data[(keysOffset + wrappedLength)..], .. data[keysOffset..(keysOffset + wrappedLength)]];
        await Check.ThrowsAsync<IncorrectPasswordException>(() => protector.RestoreBackupAsync(PasswordProtectedIdentity.FromBytes(swapped), Password));
    }

    private async Task ChangeSecrets()
    {
        using PrivateIdentity identity = await NewIdentityAsync();
        PinProtectedIdentity oldBlob = await protector.ProtectWithPinAsync(identity, PinCode);
        PasswordProtectedIdentity oldBackup = await protector.CreateBackupAsync(identity, Password);

        // New PIN: unlock extractable, protect again, forget the old blob's device key.
        PinProtectedIdentity newBlob;
        using (PrivateIdentity unlocked = await protector.UnlockWithPinAsync(oldBlob, PinCode, extractable: true))
        {
            newBlob = await protector.ProtectWithPinAsync(unlocked, "975310");
        }

        await protector.ForgetDeviceAsync(oldBlob);
        await Check.ThrowsAsync<DeviceKeyNotFoundException>(() => protector.UnlockWithPinAsync(oldBlob, PinCode));
        await Check.ThrowsAsync<IncorrectPinException>(() => protector.UnlockWithPinAsync(newBlob, PinCode));
        using (PrivateIdentity unlocked = await protector.UnlockWithPinAsync(newBlob, "975310"))
        {
            await CheckWorksAsync(unlocked, identity.PublicIdentity);
        }

        // New password: restore with the old one, back up with the new one.
        PasswordProtectedIdentity newBackup;
        using (PrivateIdentity restored = await protector.RestoreBackupAsync(oldBackup, Password, extractable: true))
        {
            newBackup = await protector.CreateBackupAsync(restored, "a new backup passphrase");
        }

        await Check.ThrowsAsync<IncorrectPasswordException>(() => protector.RestoreBackupAsync(newBackup, Password));
        using (PrivateIdentity restored = await protector.RestoreBackupAsync(newBackup, "a new backup passphrase"))
        {
            await CheckWorksAsync(restored, identity.PublicIdentity);
        }

        await protector.ForgetDeviceAsync(newBlob);
    }

    /// <summary>
    /// A device key store kept in memory: stands in for another device, and shows a custom store works. It keeps raw
    /// key bytes (fine for a test, not for real use) and imports a new non-extractable key for each caller, because
    /// callers dispose what they get.
    /// </summary>
    /// <summary>A device key store in memory, for simulating several devices and for the test vectors' fixed device key.</summary>
    internal sealed class MemoryDeviceKeyStore(ISubtleCrypto subtle) : IDeviceKeyStore
    {
        private readonly Dictionary<Guid, (byte[] Key, int Failures)> keys = [];

        /// <summary>Adds a device key with a known ID and value.</summary>
        public void Add(Guid id, byte[] key) => keys[id] = (key, 0);

        public int Count => keys.Count;

        public ValueTask<Guid> CreateAsync()
        {
            var id = Guid.NewGuid();
            keys[id] = (System.Security.Cryptography.RandomNumberGenerator.GetBytes(32), 0);
            return ValueTask.FromResult(id);
        }

        public async ValueTask<CryptoKey?> GetAsync(Guid id) =>
            keys.TryGetValue(id, out var entry)
                ? await subtle.ImportKeyAsync(KeyFormat.Raw, entry.Key, NamedAlgorithm.AesGcm, false, KeyUsages.Encrypt | KeyUsages.Decrypt)
                : null;

        public ValueTask<int> RecordFailedAttemptAsync(Guid id)
        {
            if (!keys.TryGetValue(id, out var entry))
            {
                throw new DeviceKeyNotFoundException();
            }

            keys[id] = (entry.Key, entry.Failures + 1);
            return ValueTask.FromResult(entry.Failures + 1);
        }

        public ValueTask ResetFailedAttemptsAsync(Guid id)
        {
            if (keys.TryGetValue(id, out var entry))
            {
                keys[id] = (entry.Key, 0);
            }

            return ValueTask.CompletedTask;
        }

        public ValueTask DeleteAsync(Guid id)
        {
            keys.Remove(id);
            return ValueTask.CompletedTask;
        }
    }
}
