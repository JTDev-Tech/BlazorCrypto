namespace BlazorCrypto;

/// <summary>Parameters for ECDSA signing. Mirrors the Web Crypto <c>EcdsaParams</c> dictionary.</summary>
public sealed class EcdsaParams : Algorithm, ISignAlgorithm
{
    /// <summary>Creates ECDSA parameters.</summary>
    /// <param name="hash">The hash algorithm applied to the data before signing.</param>
    public EcdsaParams(DigestAlgorithm hash) : base(AlgorithmNames.Ecdsa)
    {
        Hash = hash;
    }

    /// <summary>The hash algorithm (<c>hash</c>).</summary>
    public DigestAlgorithm Hash { get; }

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("hash", Hash.RequiredName);
    }
}

/// <summary>Parameters for generating an EC key pair. Mirrors the Web Crypto <c>EcKeyGenParams</c> dictionary.</summary>
public sealed class EcKeyGenParams : Algorithm, IKeyPairGenAlgorithm
{
    /// <summary>Creates EC key generation parameters.</summary>
    /// <param name="name"><c>"ECDSA"</c> or <c>"ECDH"</c>; see <see cref="AlgorithmNames"/>.</param>
    /// <param name="namedCurve">The curve.</param>
    public EcKeyGenParams(string name, NamedCurve namedCurve) : base(name)
    {
        NamedCurve = namedCurve;
    }

    /// <summary>The curve (<c>namedCurve</c>).</summary>
    public NamedCurve NamedCurve { get; }

    /// <summary>Parameters for an ECDSA key pair.</summary>
    public static EcKeyGenParams Ecdsa(NamedCurve namedCurve) => new(AlgorithmNames.Ecdsa, namedCurve);

    /// <summary>Parameters for an ECDH key pair.</summary>
    public static EcKeyGenParams Ecdh(NamedCurve namedCurve) => new(AlgorithmNames.Ecdh, namedCurve);

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("namedCurve", NamedCurve.RequiredName);
    }
}

/// <summary>Parameters for importing an EC key. Mirrors the Web Crypto <c>EcKeyImportParams</c> dictionary.</summary>
public sealed class EcKeyImportParams : Algorithm, IKeyImportAlgorithm
{
    /// <summary>Creates EC key import parameters.</summary>
    /// <param name="name"><c>"ECDSA"</c> or <c>"ECDH"</c>; see <see cref="AlgorithmNames"/>.</param>
    /// <param name="namedCurve">The curve.</param>
    public EcKeyImportParams(string name, NamedCurve namedCurve) : base(name)
    {
        NamedCurve = namedCurve;
    }

    /// <summary>The curve (<c>namedCurve</c>).</summary>
    public NamedCurve NamedCurve { get; }

    /// <summary>Parameters for importing an ECDSA key.</summary>
    public static EcKeyImportParams Ecdsa(NamedCurve namedCurve) => new(AlgorithmNames.Ecdsa, namedCurve);

    /// <summary>Parameters for importing an ECDH key.</summary>
    public static EcKeyImportParams Ecdh(NamedCurve namedCurve) => new(AlgorithmNames.Ecdh, namedCurve);

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("namedCurve", NamedCurve.RequiredName);
    }
}

/// <summary>
/// Parameters for deriving a shared secret with ECDH or X25519. Mirrors the Web Crypto
/// <c>EcdhKeyDeriveParams</c> dictionary, which the specification uses for both.
/// </summary>
public sealed class EcdhKeyDeriveParams : Algorithm, IKeyDeriveAlgorithm
{
    /// <summary>Creates ECDH key derivation parameters.</summary>
    /// <param name="publicKey">The other party's public key.</param>
    public EcdhKeyDeriveParams(CryptoKey publicKey) : this(AlgorithmNames.Ecdh, publicKey)
    {
    }

    /// <summary>Creates key agreement parameters for the algorithm with the given name.</summary>
    /// <param name="name"><c>"ECDH"</c> or <c>"X25519"</c>; see <see cref="AlgorithmNames"/>.</param>
    /// <param name="publicKey">The other party's public key.</param>
    public EcdhKeyDeriveParams(string name, CryptoKey publicKey) : base(name)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        PublicKey = publicKey;
    }

    /// <summary>The other party's public key (<c>public</c>).</summary>
    public CryptoKey PublicKey { get; }

    /// <summary>Parameters for an X25519 key agreement with <paramref name="publicKey"/>.</summary>
    public static EcdhKeyDeriveParams X25519(CryptoKey publicKey) => new(AlgorithmNames.X25519, publicKey);

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("public", PublicKey);
    }
}
