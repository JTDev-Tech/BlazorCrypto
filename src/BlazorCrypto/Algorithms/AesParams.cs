namespace BlazorCrypto;

/// <summary>Parameters for AES-CTR encryption. Mirrors the Web Crypto <c>AesCtrParams</c> dictionary.</summary>
public sealed class AesCtrParams : Algorithm, IEncryptAlgorithm, IWrapAlgorithm
{
    /// <summary>Creates AES-CTR parameters.</summary>
    /// <param name="counter">The 16-byte initial counter block.</param>
    /// <param name="length">The number of rightmost bits of <paramref name="counter"/> used as the counter (1 to 128).</param>
    public AesCtrParams(ReadOnlyMemory<byte> counter, int length) : base(AlgorithmNames.AesCtr)
    {
        Counter = counter;
        Length = length;
    }

    /// <summary>The initial counter block (<c>counter</c>).</summary>
    public ReadOnlyMemory<byte> Counter { get; }

    /// <summary>The number of counter bits (<c>length</c>).</summary>
    public int Length { get; }

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("counter", Counter);
        writer.Write("length", Length);
    }
}

/// <summary>Parameters for AES-CBC encryption. Mirrors the Web Crypto <c>AesCbcParams</c> dictionary.</summary>
public sealed class AesCbcParams : Algorithm, IEncryptAlgorithm, IWrapAlgorithm
{
    /// <summary>Creates AES-CBC parameters.</summary>
    /// <param name="iv">The 16-byte initialization vector. It must be unpredictable.</param>
    public AesCbcParams(ReadOnlyMemory<byte> iv) : base(AlgorithmNames.AesCbc)
    {
        Iv = iv;
    }

    /// <summary>The initialization vector (<c>iv</c>).</summary>
    public ReadOnlyMemory<byte> Iv { get; }

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("iv", Iv);
    }
}

/// <summary>Parameters for AES-GCM encryption. Mirrors the Web Crypto <c>AesGcmParams</c> dictionary.</summary>
public sealed class AesGcmParams : Algorithm, IEncryptAlgorithm, IWrapAlgorithm
{
    /// <summary>Creates AES-GCM parameters.</summary>
    /// <param name="iv">The initialization vector, 12 bytes recommended. It must never be reused with the same key.</param>
    public AesGcmParams(ReadOnlyMemory<byte> iv) : base(AlgorithmNames.AesGcm)
    {
        Iv = iv;
    }

    /// <summary>The initialization vector (<c>iv</c>).</summary>
    public ReadOnlyMemory<byte> Iv { get; }

    /// <summary>Data that is authenticated but not encrypted (<c>additionalData</c>). Optional.</summary>
    public ReadOnlyMemory<byte>? AdditionalData { get; init; }

    /// <summary>The authentication tag size in bits (<c>tagLength</c>). Optional, the browser default is 128.</summary>
    public int? TagLength { get; init; }

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("iv", Iv);
        if (AdditionalData is { } additionalData)
        {
            writer.Write("additionalData", additionalData);
        }

        if (TagLength is { } tagLength)
        {
            writer.Write("tagLength", tagLength);
        }
    }
}

/// <summary>
/// Parameters for generating an AES key, or the <c>derivedKeyType</c> of
/// <see cref="ISubtleCrypto.DeriveKeyAsync"/>. Mirrors the Web Crypto <c>AesKeyGenParams</c> and
/// <c>AesDerivedKeyParams</c> dictionaries, which have the same members.
/// </summary>
public sealed class AesKeyGenParams : Algorithm, ISecretKeyGenAlgorithm, IDerivedKeyAlgorithm
{
    /// <summary>Creates AES key generation parameters.</summary>
    /// <param name="name">One of <c>"AES-CTR"</c>, <c>"AES-CBC"</c>, <c>"AES-GCM"</c> or <c>"AES-KW"</c>; see <see cref="AlgorithmNames"/>.</param>
    /// <param name="length">The key length in bits: 128, 192 or 256.</param>
    public AesKeyGenParams(string name, int length) : base(name)
    {
        Length = length;
    }

    /// <summary>The key length in bits (<c>length</c>).</summary>
    public int Length { get; }

    /// <summary>Parameters for an AES-CTR key of <paramref name="length"/> bits.</summary>
    public static AesKeyGenParams AesCtr(int length) => new(AlgorithmNames.AesCtr, length);

    /// <summary>Parameters for an AES-CBC key of <paramref name="length"/> bits.</summary>
    public static AesKeyGenParams AesCbc(int length) => new(AlgorithmNames.AesCbc, length);

    /// <summary>Parameters for an AES-GCM key of <paramref name="length"/> bits.</summary>
    public static AesKeyGenParams AesGcm(int length) => new(AlgorithmNames.AesGcm, length);

    /// <summary>Parameters for an AES-KW key of <paramref name="length"/> bits.</summary>
    public static AesKeyGenParams AesKw(int length) => new(AlgorithmNames.AesKw, length);

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("length", Length);
    }
}
