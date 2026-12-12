namespace BlazorCrypto;

/// <summary>An asymmetric key pair. Mirrors the Web Crypto <c>CryptoKeyPair</c> dictionary.</summary>
public sealed class CryptoKeyPair : IDisposable
{
    /// <summary>Creates a key pair.</summary>
    /// <param name="publicKey">The public key.</param>
    /// <param name="privateKey">The private key.</param>
    public CryptoKeyPair(CryptoKey publicKey, CryptoKey privateKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(privateKey);
        PublicKey = publicKey;
        PrivateKey = privateKey;
    }

    /// <summary>The public key (<c>publicKey</c>). Always extractable.</summary>
    public CryptoKey PublicKey { get; }

    /// <summary>The private key (<c>privateKey</c>).</summary>
    public CryptoKey PrivateKey { get; }

    /// <summary>Disposes both keys.</summary>
    public void Dispose()
    {
        PublicKey.Dispose();
        PrivateKey.Dispose();
    }

    /// <summary>Deconstructs the pair into its two keys.</summary>
    public void Deconstruct(out CryptoKey publicKey, out CryptoKey privateKey)
    {
        publicKey = PublicKey;
        privateKey = PrivateKey;
    }
}
