namespace BlazorCrypto;

/// <summary>Parameters for generating an HMAC key. Mirrors the Web Crypto <c>HmacKeyGenParams</c> dictionary.</summary>
public sealed class HmacKeyGenParams : Algorithm, ISecretKeyGenAlgorithm
{
    /// <summary>Creates HMAC key generation parameters.</summary>
    /// <param name="hash">The hash algorithm the key is bound to.</param>
    public HmacKeyGenParams(DigestAlgorithm hash) : base(AlgorithmNames.Hmac)
    {
        Hash = hash;
    }

    /// <summary>The hash algorithm (<c>hash</c>).</summary>
    public DigestAlgorithm Hash { get; }

    /// <summary>The key length in bits (<c>length</c>). Optional, the default is the hash's block size.</summary>
    public int? Length { get; init; }

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("hash", Hash.RequiredName);
        if (Length is { } length)
        {
            writer.Write("length", length);
        }
    }
}

/// <summary>
/// Parameters for importing an HMAC key, or the <c>derivedKeyType</c> of <see cref="ISubtleCrypto.DeriveKeyAsync"/>.
/// Mirrors the Web Crypto <c>HmacImportParams</c> dictionary.
/// </summary>
public sealed class HmacImportParams : Algorithm, IKeyImportAlgorithm, IDerivedKeyAlgorithm
{
    /// <summary>Creates HMAC key import parameters.</summary>
    /// <param name="hash">The hash algorithm the key is bound to.</param>
    public HmacImportParams(DigestAlgorithm hash) : base(AlgorithmNames.Hmac)
    {
        Hash = hash;
    }

    /// <summary>The hash algorithm (<c>hash</c>).</summary>
    public DigestAlgorithm Hash { get; }

    /// <summary>The key length in bits (<c>length</c>). Optional.</summary>
    public int? Length { get; init; }

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("hash", Hash.RequiredName);
        if (Length is { } length)
        {
            writer.Write("length", length);
        }
    }
}
