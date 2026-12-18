namespace BlazorCrypto.Messaging;

/// <summary>Finds a sender's public identity from the fingerprint in a message. Usually backed by the app's contact list.</summary>
public interface ISenderResolver
{
    /// <summary>Gets the identity with the given fingerprint, or <see langword="null"/> if it is unknown.</summary>
    /// <param name="fingerprint">The 32-byte <see cref="PublicIdentity.Fingerprint"/>.</param>
    ValueTask<PublicIdentity?> ResolveAsync(ReadOnlyMemory<byte> fingerprint);
}

/// <summary>
/// Persists private identities. Implemented by the app; the library ships no implementation.
/// Persisting an identity requires it to be extractable.
/// </summary>
public interface IIdentityStore
{
    /// <summary>Saves an identity under a name, replacing any identity already saved under it.</summary>
    ValueTask SaveAsync(string name, PrivateIdentityData identity);

    /// <summary>Loads the identity saved under a name, or returns <see langword="null"/>.</summary>
    ValueTask<PrivateIdentityData?> LoadAsync(string name);

    /// <summary>Deletes the identity saved under a name, if any.</summary>
    ValueTask DeleteAsync(string name);
}
