namespace BlazorCrypto;

/// <summary>Parameters for RSA-OAEP encryption. Mirrors the Web Crypto <c>RsaOaepParams</c> dictionary.</summary>
public sealed class RsaOaepParams : Algorithm, IEncryptAlgorithm, IWrapAlgorithm
{
    /// <summary>Creates RSA-OAEP parameters.</summary>
    public RsaOaepParams() : base(AlgorithmNames.RsaOaep)
    {
    }

    /// <summary>A label bound to the ciphertext (<c>label</c>). Optional.</summary>
    public ReadOnlyMemory<byte>? Label { get; init; }

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        if (Label is { } label)
        {
            writer.Write("label", label);
        }
    }
}

/// <summary>Parameters for RSA-PSS signing. Mirrors the Web Crypto <c>RsaPssParams</c> dictionary.</summary>
public sealed class RsaPssParams : Algorithm, ISignAlgorithm
{
    /// <summary>Creates RSA-PSS parameters.</summary>
    /// <param name="saltLength">The salt length in bytes, usually the hash output length (32 for SHA-256).</param>
    public RsaPssParams(int saltLength) : base(AlgorithmNames.RsaPss)
    {
        SaltLength = saltLength;
    }

    /// <summary>The salt length in bytes (<c>saltLength</c>).</summary>
    public int SaltLength { get; }

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("saltLength", SaltLength);
    }
}

/// <summary>
/// Parameters for generating an RSA key pair. Mirrors the Web Crypto <c>RsaHashedKeyGenParams</c> dictionary.
/// </summary>
public sealed class RsaHashedKeyGenParams : Algorithm, IKeyPairGenAlgorithm
{
    private static readonly byte[] DefaultPublicExponent = [0x01, 0x00, 0x01];

    /// <summary>Creates RSA key generation parameters.</summary>
    /// <param name="name">One of <c>"RSASSA-PKCS1-v1_5"</c>, <c>"RSA-PSS"</c> or <c>"RSA-OAEP"</c>; see <see cref="AlgorithmNames"/>.</param>
    /// <param name="modulusLength">The modulus length in bits, at least 2048 recommended.</param>
    /// <param name="hash">The hash algorithm the key is bound to.</param>
    public RsaHashedKeyGenParams(string name, int modulusLength, DigestAlgorithm hash) : base(name)
    {
        ModulusLength = modulusLength;
        Hash = hash;
    }

    /// <summary>The modulus length in bits (<c>modulusLength</c>).</summary>
    public int ModulusLength { get; }

    /// <summary>
    /// The public exponent as a big-endian unsigned integer (<c>publicExponent</c>).
    /// Defaults to 65537 (<c>[0x01, 0x00, 0x01]</c>), which is the value to use unless you have a specific reason.
    /// </summary>
    public ReadOnlyMemory<byte> PublicExponent { get; init; } = DefaultPublicExponent;

    /// <summary>The hash algorithm (<c>hash</c>).</summary>
    public DigestAlgorithm Hash { get; }

    /// <summary>Parameters for an RSASSA-PKCS1-v1_5 key pair.</summary>
    public static RsaHashedKeyGenParams RsaSsaPkcs1V15(int modulusLength, DigestAlgorithm hash) => new(AlgorithmNames.RsaSsaPkcs1V15, modulusLength, hash);

    /// <summary>Parameters for an RSA-PSS key pair.</summary>
    public static RsaHashedKeyGenParams RsaPss(int modulusLength, DigestAlgorithm hash) => new(AlgorithmNames.RsaPss, modulusLength, hash);

    /// <summary>Parameters for an RSA-OAEP key pair.</summary>
    public static RsaHashedKeyGenParams RsaOaep(int modulusLength, DigestAlgorithm hash) => new(AlgorithmNames.RsaOaep, modulusLength, hash);

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("modulusLength", ModulusLength);
        writer.Write("publicExponent", PublicExponent);
        writer.Write("hash", Hash.RequiredName);
    }
}

/// <summary>Parameters for importing an RSA key. Mirrors the Web Crypto <c>RsaHashedImportParams</c> dictionary.</summary>
public sealed class RsaHashedImportParams : Algorithm, IKeyImportAlgorithm
{
    /// <summary>Creates RSA key import parameters.</summary>
    /// <param name="name">One of <c>"RSASSA-PKCS1-v1_5"</c>, <c>"RSA-PSS"</c> or <c>"RSA-OAEP"</c>; see <see cref="AlgorithmNames"/>.</param>
    /// <param name="hash">The hash algorithm the key is bound to.</param>
    public RsaHashedImportParams(string name, DigestAlgorithm hash) : base(name)
    {
        Hash = hash;
    }

    /// <summary>The hash algorithm (<c>hash</c>).</summary>
    public DigestAlgorithm Hash { get; }

    /// <summary>Parameters for importing an RSASSA-PKCS1-v1_5 key.</summary>
    public static RsaHashedImportParams RsaSsaPkcs1V15(DigestAlgorithm hash) => new(AlgorithmNames.RsaSsaPkcs1V15, hash);

    /// <summary>Parameters for importing an RSA-PSS key.</summary>
    public static RsaHashedImportParams RsaPss(DigestAlgorithm hash) => new(AlgorithmNames.RsaPss, hash);

    /// <summary>Parameters for importing an RSA-OAEP key.</summary>
    public static RsaHashedImportParams RsaOaep(DigestAlgorithm hash) => new(AlgorithmNames.RsaOaep, hash);

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("hash", Hash.RequiredName);
    }
}
