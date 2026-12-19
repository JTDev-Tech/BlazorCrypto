namespace BlazorCrypto.Messaging;

/// <summary>Finds a sender's public identity from the fingerprint in a message. Usually backed by the app's contact list.</summary>
public interface ISenderResolver
{
    /// <summary>Gets the identity with the given fingerprint, or <see langword="null"/> if it is unknown.</summary>
    /// <param name="fingerprint">The 32-byte <see cref="PublicIdentity.Fingerprint"/>.</param>
    ValueTask<PublicIdentity?> ResolveAsync(ReadOnlyMemory<byte> fingerprint);
}

/// <summary>
/// Stores PIN-protected identities on this device. Implemented by the app (local storage, IndexedDB, …); the
/// blobs are useless without the PIN and this device's device key.
/// </summary>
public interface IIdentityStore
{
    /// <summary>Saves an identity under a name, replacing any identity already saved under it.</summary>
    ValueTask SaveAsync(string name, Protection.PinProtectedIdentity identity);

    /// <summary>Loads the identity saved under a name, or returns <see langword="null"/>.</summary>
    ValueTask<Protection.PinProtectedIdentity?> LoadAsync(string name);

    /// <summary>Deletes the identity saved under a name, if any.</summary>
    ValueTask DeleteAsync(string name);
}
