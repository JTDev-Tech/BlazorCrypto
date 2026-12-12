namespace BlazorCrypto;

/// <summary>
/// Identifies a hash algorithm, as used by <see cref="ISubtleCrypto.DigestAsync"/> and by the
/// <c>hash</c> member of algorithm parameters. Modeled after
/// <see cref="System.Security.Cryptography.HashAlgorithmName"/> so names the browser adds later can be used too.
/// </summary>
public readonly struct DigestAlgorithm : IEquatable<DigestAlgorithm>
{
    /// <summary>Creates an identifier for the hash algorithm with the given Web Crypto name.</summary>
    /// <param name="name">The Web Crypto algorithm name, e.g. <c>"SHA-256"</c>.</param>
    public DigestAlgorithm(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        Name = name;
    }

    /// <summary><c>"SHA-1"</c>. Not recommended for new uses.</summary>
    public static DigestAlgorithm Sha1 { get; } = new("SHA-1");

    /// <summary><c>"SHA-256"</c></summary>
    public static DigestAlgorithm Sha256 { get; } = new("SHA-256");

    /// <summary><c>"SHA-384"</c></summary>
    public static DigestAlgorithm Sha384 { get; } = new("SHA-384");

    /// <summary><c>"SHA-512"</c></summary>
    public static DigestAlgorithm Sha512 { get; } = new("SHA-512");

    /// <summary>The Web Crypto algorithm name, or <see langword="null"/> for <see langword="default"/>.</summary>
    public string? Name { get; }

    internal string RequiredName => Name ?? throw new ArgumentException("A default DigestAlgorithm has no name.");

    /// <inheritdoc/>
    public bool Equals(DigestAlgorithm other) => string.Equals(Name, other.Name, StringComparison.OrdinalIgnoreCase);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is DigestAlgorithm other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode() => Name is null ? 0 : StringComparer.OrdinalIgnoreCase.GetHashCode(Name);

    /// <inheritdoc/>
    public override string ToString() => Name ?? string.Empty;

    /// <summary>Compares two identifiers by name, ignoring case as Web Crypto does.</summary>
    public static bool operator ==(DigestAlgorithm left, DigestAlgorithm right) => left.Equals(right);

    /// <summary>Compares two identifiers by name, ignoring case as Web Crypto does.</summary>
    public static bool operator !=(DigestAlgorithm left, DigestAlgorithm right) => !left.Equals(right);
}
