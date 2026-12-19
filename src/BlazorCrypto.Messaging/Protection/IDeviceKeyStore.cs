namespace BlazorCrypto.Messaging.Protection;

/// <summary>
/// Keeps device keys: non-extractable AES keys that never leave this browser, plus a count of wrong PINs for each.
/// The default, <see cref="IndexedDbDeviceKeyStore"/>, keeps them in IndexedDB.
/// </summary>
public interface IDeviceKeyStore
{
    /// <summary>Generates and stores a new non-extractable AES-256-GCM device key.</summary>
    /// <returns>The new key's ID.</returns>
    ValueTask<Guid> CreateAsync();

    /// <summary>Gets a device key, or <see langword="null"/> if there is none with that ID on this device.</summary>
    ValueTask<CryptoKey?> GetAsync(Guid id);

    /// <summary>Adds a wrong PIN attempt and returns the total so far.</summary>
    ValueTask<int> RecordFailedAttemptAsync(Guid id);

    /// <summary>Resets the wrong PIN count after a successful unlock.</summary>
    ValueTask ResetFailedAttemptsAsync(Guid id);

    /// <summary>Deletes a device key, if it exists.</summary>
    ValueTask DeleteAsync(Guid id);
}

/// <summary>
/// Keeps device keys in IndexedDB (database <c>BlazorCrypto.Messaging</c>, object store <c>deviceKeys</c>).
/// IndexedDB stores the <see cref="CryptoKey"/> object itself, so its bytes can't be read by page scripts.
/// </summary>
public sealed class IndexedDbDeviceKeyStore : IDeviceKeyStore
{
    /// <inheritdoc/>
    public ValueTask<Guid> CreateAsync() => throw new NotImplementedException();

    /// <inheritdoc/>
    public ValueTask<CryptoKey?> GetAsync(Guid id) => throw new NotImplementedException();

    /// <inheritdoc/>
    public ValueTask<int> RecordFailedAttemptAsync(Guid id) => throw new NotImplementedException();

    /// <inheritdoc/>
    public ValueTask ResetFailedAttemptsAsync(Guid id) => throw new NotImplementedException();

    /// <inheritdoc/>
    public ValueTask DeleteAsync(Guid id) => throw new NotImplementedException();
}
