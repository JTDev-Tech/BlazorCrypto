namespace BlazorCrypto;

/// <summary>Parameters for HKDF key derivation. Mirrors the Web Crypto <c>HkdfParams</c> dictionary.</summary>
public sealed class HkdfParams : Algorithm, IKeyDeriveAlgorithm
{
    /// <summary>Creates HKDF parameters.</summary>
    /// <param name="hash">The hash algorithm.</param>
    /// <param name="salt">The salt. It may be empty.</param>
    /// <param name="info">Application-specific context. It may be empty.</param>
    public HkdfParams(DigestAlgorithm hash, ReadOnlyMemory<byte> salt, ReadOnlyMemory<byte> info) : base(AlgorithmNames.Hkdf)
    {
        Hash = hash;
        Salt = salt;
        Info = info;
    }

    /// <summary>The hash algorithm (<c>hash</c>).</summary>
    public DigestAlgorithm Hash { get; }

    /// <summary>The salt (<c>salt</c>).</summary>
    public ReadOnlyMemory<byte> Salt { get; }

    /// <summary>Application-specific context (<c>info</c>).</summary>
    public ReadOnlyMemory<byte> Info { get; }

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("hash", Hash.RequiredName);
        writer.Write("salt", Salt);
        writer.Write("info", Info);
    }
}

/// <summary>Parameters for PBKDF2 key derivation. Mirrors the Web Crypto <c>Pbkdf2Params</c> dictionary.</summary>
public sealed class Pbkdf2Params : Algorithm, IKeyDeriveAlgorithm
{
    /// <summary>Creates PBKDF2 parameters.</summary>
    /// <param name="hash">The hash algorithm.</param>
    /// <param name="salt">A random salt, at least 16 bytes.</param>
    /// <param name="iterations">The iteration count. OWASP recommends at least 600,000 for SHA-256.</param>
    public Pbkdf2Params(DigestAlgorithm hash, ReadOnlyMemory<byte> salt, int iterations) : base(AlgorithmNames.Pbkdf2)
    {
        Hash = hash;
        Salt = salt;
        Iterations = iterations;
    }

    /// <summary>The hash algorithm (<c>hash</c>).</summary>
    public DigestAlgorithm Hash { get; }

    /// <summary>The salt (<c>salt</c>).</summary>
    public ReadOnlyMemory<byte> Salt { get; }

    /// <summary>The iteration count (<c>iterations</c>).</summary>
    public int Iterations { get; }

    internal override void WriteTo(IAlgorithmWriter writer)
    {
        base.WriteTo(writer);
        writer.Write("hash", Hash.RequiredName);
        writer.Write("salt", Salt);
        writer.Write("iterations", Iterations);
    }
}
