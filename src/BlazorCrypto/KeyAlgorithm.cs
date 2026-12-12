namespace BlazorCrypto;

/// <summary>
/// The algorithm a <see cref="CryptoKey"/> is for, as reported by the browser. Mirrors the Web Crypto
/// <c>KeyAlgorithm</c> dictionary. Algorithms with extra members are returned as one of the derived types.
/// </summary>
public class KeyAlgorithm
{
    /// <summary>Creates a key algorithm description.</summary>
    /// <param name="name">The algorithm name.</param>
    public KeyAlgorithm(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        Name = name;
    }

    /// <summary>The algorithm name (<c>name</c>).</summary>
    public string Name { get; }

    /// <inheritdoc/>
    public override string ToString() => Name;
}

/// <summary>An AES key's algorithm. Mirrors the Web Crypto <c>AesKeyAlgorithm</c> dictionary.</summary>
public sealed class AesKeyAlgorithm : KeyAlgorithm
{
    /// <summary>Creates an AES key algorithm description.</summary>
    public AesKeyAlgorithm(string name, int length) : base(name)
    {
        Length = length;
    }

    /// <summary>The key length in bits (<c>length</c>).</summary>
    public int Length { get; }
}

/// <summary>An HMAC key's algorithm. Mirrors the Web Crypto <c>HmacKeyAlgorithm</c> dictionary.</summary>
public sealed class HmacKeyAlgorithm : KeyAlgorithm
{
    /// <summary>Creates an HMAC key algorithm description.</summary>
    public HmacKeyAlgorithm(string name, DigestAlgorithm hash, int length) : base(name)
    {
        Hash = hash;
        Length = length;
    }

    /// <summary>The hash algorithm (<c>hash</c>).</summary>
    public DigestAlgorithm Hash { get; }

    /// <summary>The key length in bits (<c>length</c>).</summary>
    public int Length { get; }
}

/// <summary>An RSA key's algorithm. Mirrors the Web Crypto <c>RsaKeyAlgorithm</c> dictionary.</summary>
public class RsaKeyAlgorithm : KeyAlgorithm
{
    /// <summary>Creates an RSA key algorithm description.</summary>
    public RsaKeyAlgorithm(string name, int modulusLength, ReadOnlyMemory<byte> publicExponent) : base(name)
    {
        ModulusLength = modulusLength;
        PublicExponent = publicExponent;
    }

    /// <summary>The modulus length in bits (<c>modulusLength</c>).</summary>
    public int ModulusLength { get; }

    /// <summary>The public exponent as a big-endian unsigned integer (<c>publicExponent</c>).</summary>
    public ReadOnlyMemory<byte> PublicExponent { get; }
}

/// <summary>A hashed RSA key's algorithm. Mirrors the Web Crypto <c>RsaHashedKeyAlgorithm</c> dictionary.</summary>
public sealed class RsaHashedKeyAlgorithm : RsaKeyAlgorithm
{
    /// <summary>Creates a hashed RSA key algorithm description.</summary>
    public RsaHashedKeyAlgorithm(string name, int modulusLength, ReadOnlyMemory<byte> publicExponent, DigestAlgorithm hash)
        : base(name, modulusLength, publicExponent)
    {
        Hash = hash;
    }

    /// <summary>The hash algorithm (<c>hash</c>).</summary>
    public DigestAlgorithm Hash { get; }
}

/// <summary>An EC key's algorithm. Mirrors the Web Crypto <c>EcKeyAlgorithm</c> dictionary.</summary>
public sealed class EcKeyAlgorithm : KeyAlgorithm
{
    /// <summary>Creates an EC key algorithm description.</summary>
    public EcKeyAlgorithm(string name, NamedCurve namedCurve) : base(name)
    {
        NamedCurve = namedCurve;
    }

    /// <summary>The curve (<c>namedCurve</c>).</summary>
    public NamedCurve NamedCurve { get; }
}
