namespace BlazorCrypto.Messaging;

/// <summary>
/// An identity's private keys: a signing key pair and an agreement key pair of one suite, held by the browser.
/// Create one with <see cref="ISecureMessenger.CreateIdentityAsync"/>, or get it back from a wrapped blob with
/// <see cref="Protection.IIdentityProtector"/>. The private keys can only leave the browser wrapped.
/// </summary>
public sealed class PrivateIdentity : IDisposable
{
    private readonly CryptoKey signingKey;
    private readonly CryptoKey agreementKey;
    private bool disposed;

    internal PrivateIdentity(PublicIdentity publicIdentity, CryptoKey signingKey, CryptoKey agreementKey, bool extractable)
    {
        PublicIdentity = publicIdentity;
        this.signingKey = signingKey;
        this.agreementKey = agreementKey;
        Extractable = extractable;
    }

    /// <summary>The public half, to give to the other party.</summary>
    public PublicIdentity PublicIdentity { get; }

    /// <summary>The identity's cipher suite.</summary>
    public CipherSuite Suite => PublicIdentity.Suite;

    /// <summary>
    /// Whether the private keys can be wrapped. <see cref="Protection.IIdentityProtector"/> needs this to create a
    /// PIN blob or a password backup.
    /// </summary>
    public bool Extractable { get; }

    /// <summary>The signing private key.</summary>
    internal CryptoKey SigningKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return signingKey;
        }
    }

    /// <summary>The agreement private key.</summary>
    internal CryptoKey AgreementKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return agreementKey;
        }
    }

    /// <summary>Releases the browser key handles.</summary>
    public void Dispose()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        signingKey.Dispose();
        agreementKey.Dispose();
    }
}
