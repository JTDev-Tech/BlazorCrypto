using System.Runtime.InteropServices.JavaScript;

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
    /// <exception cref="DeviceKeyNotFoundException">There is no device key with that ID.</exception>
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
/// <remarks>IndexedDB errors (for example storage being unavailable) are thrown as <see cref="SecureMessagingException"/>.</remarks>
public sealed partial class IndexedDbDeviceKeyStore : IDeviceKeyStore
{
    private const string ModuleName = "BlazorCrypto.Messaging";
    private const string ModuleUrl = "../_content/BlazorCrypto.Messaging/blazorcrypto.messaging.js";

    private static readonly Lock ModuleLock = new();
    private static Task<JSObject>? module;

    /// <inheritdoc/>
    public async ValueTask<Guid> CreateAsync()
    {
        await EnsureLoadedAsync().ConfigureAwait(false);
        Guid id = Guid.NewGuid();
        await RunAsync(() => CreateDeviceKey(Key(id))).ConfigureAwait(false);
        return id;
    }

    /// <inheritdoc/>
    public async ValueTask<CryptoKey?> GetAsync(Guid id)
    {
        await EnsureLoadedAsync().ConfigureAwait(false);
        JSObject? key = await RunAsync(() => GetDeviceKey(Key(id))).ConfigureAwait(false);
        return key is null ? null : CryptoKey.FromJSObject(key);
    }

    /// <inheritdoc/>
    public async ValueTask<int> RecordFailedAttemptAsync(Guid id)
    {
        await EnsureLoadedAsync().ConfigureAwait(false);
        int count = await RunAsync(() => RecordFailedAttempt(Key(id))).ConfigureAwait(false);
        return count >= 0 ? count : throw new DeviceKeyNotFoundException("The device key is not on this device.");
    }

    /// <inheritdoc/>
    public async ValueTask ResetFailedAttemptsAsync(Guid id)
    {
        await EnsureLoadedAsync().ConfigureAwait(false);
        await RunAsync(() => ResetFailedAttempts(Key(id))).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async ValueTask DeleteAsync(Guid id)
    {
        await EnsureLoadedAsync().ConfigureAwait(false);
        await RunAsync(() => DeleteDeviceKey(Key(id))).ConfigureAwait(false);
    }

    private static string Key(Guid id) => id.ToString("D");

    private static async Task EnsureLoadedAsync()
    {
        // CryptoKey.FromJSObject needs BlazorCrypto's own module too.
        await Crypto.InitializeAsync().ConfigureAwait(false);
        Task<JSObject> load;
        lock (ModuleLock)
        {
            load = module ??= LoadModuleAsync();
        }

        await load.ConfigureAwait(false);
    }

    private static async Task<JSObject> LoadModuleAsync()
    {
        try
        {
            return await JSHost.ImportAsync(ModuleName, ModuleUrl).ConfigureAwait(false);
        }
        catch
        {
            // Allow a later call to retry.
            lock (ModuleLock)
            {
                module = null;
            }

            throw;
        }
    }

    private static async Task<T> RunAsync<T>(Func<Task<T>> action)
    {
        try
        {
            return await action().ConfigureAwait(false);
        }
        catch (JSException ex)
        {
            throw new SecureMessagingException($"The device key store failed: {ex.Message}", ex);
        }
    }

    private static async Task RunAsync(Func<Task> action)
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (JSException ex)
        {
            throw new SecureMessagingException($"The device key store failed: {ex.Message}", ex);
        }
    }

    [JSImport("createDeviceKey", ModuleName)]
    private static partial Task CreateDeviceKey(string id);

    [JSImport("getDeviceKey", ModuleName)]
    private static partial Task<JSObject?> GetDeviceKey(string id);

    [JSImport("recordFailedAttempt", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Number>>]
    private static partial Task<int> RecordFailedAttempt(string id);

    [JSImport("resetFailedAttempts", ModuleName)]
    private static partial Task ResetFailedAttempts(string id);

    [JSImport("deleteDeviceKey", ModuleName)]
    private static partial Task DeleteDeviceKey(string id);
}
