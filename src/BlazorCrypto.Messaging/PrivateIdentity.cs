namespace BlazorCrypto.Messaging;

/// <summary>
/// An identity's private keys: a signing key pair and an agreement key pair of one suite, held by the browser.
/// Create one with <see cref="ISecureMessenger.CreateIdentityAsync"/> or <see cref="ISecureMessenger.ImportIdentityAsync"/>.
/// </summary>
public sealed class PrivateIdentity : IDisposable
{
    private PrivateIdentity()
    {
    }

    /// <summary>The public half, to give to the other party.</summary>
    public PublicIdentity PublicIdentity => throw new NotImplementedException();

    /// <summary>The identity's cipher suite.</summary>
    public CipherSuite Suite => PublicIdentity.Suite;

    /// <summary>Whether the private keys can be exported with <see cref="ExportAsync"/>.</summary>
    public bool Extractable => throw new NotImplementedException();

    /// <summary>Exports the private keys, for an <see cref="IIdentityStore"/>.</summary>
    /// <exception cref="InvalidOperationException">The identity is not <see cref="Extractable"/>.</exception>
    public Task<PrivateIdentityData> ExportAsync() => throw new NotImplementedException();

    /// <summary>Releases the browser key handles.</summary>
    public void Dispose() => throw new NotImplementedException();
}

/// <summary>An exported private identity: its suite and the PKCS#8 encodings of both private keys.</summary>
/// <param name="Suite">The identity's suite.</param>
/// <param name="SigningKeyPkcs8">The signing private key, PKCS#8 encoded.</param>
/// <param name="AgreementKeyPkcs8">The agreement private key, PKCS#8 encoded.</param>
public sealed record PrivateIdentityData(CipherSuite Suite, ReadOnlyMemory<byte> SigningKeyPkcs8, ReadOnlyMemory<byte> AgreementKeyPkcs8)
{
    /// <summary>Encodes the data in a single versioned byte array.</summary>
    public byte[] ToBytes() => throw new NotImplementedException();

    /// <summary>Decodes data written by <see cref="ToBytes"/>.</summary>
    /// <exception cref="MessageFormatException">The data is invalid.</exception>
    public static PrivateIdentityData FromBytes(ReadOnlySpan<byte> data) => throw new NotImplementedException();
}
