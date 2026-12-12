namespace BlazorCrypto;

/// <summary>
/// Identifies an elliptic curve for ECDSA and ECDH. Mirrors the Web Crypto <c>NamedCurve</c> string type.
/// </summary>
public readonly struct NamedCurve : IEquatable<NamedCurve>
{
    /// <summary>Creates an identifier for the curve with the given Web Crypto name.</summary>
    /// <param name="name">The Web Crypto curve name, e.g. <c>"P-256"</c>.</param>
    public NamedCurve(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        Name = name;
    }

    /// <summary><c>"P-256"</c> (secp256r1).</summary>
    public static NamedCurve P256 { get; } = new("P-256");

    /// <summary><c>"P-384"</c> (secp384r1).</summary>
    public static NamedCurve P384 { get; } = new("P-384");

    /// <summary><c>"P-521"</c> (secp521r1).</summary>
    public static NamedCurve P521 { get; } = new("P-521");

    /// <summary>The Web Crypto curve name, or <see langword="null"/> for <see langword="default"/>.</summary>
    public string? Name { get; }

    internal string RequiredName => Name ?? throw new ArgumentException("A default NamedCurve has no name.");

    /// <inheritdoc/>
    public bool Equals(NamedCurve other) => string.Equals(Name, other.Name, StringComparison.Ordinal);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is NamedCurve other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode() => Name is null ? 0 : StringComparer.Ordinal.GetHashCode(Name);

    /// <inheritdoc/>
    public override string ToString() => Name ?? string.Empty;

    /// <summary>Compares two curves by name.</summary>
    public static bool operator ==(NamedCurve left, NamedCurve right) => left.Equals(right);

    /// <summary>Compares two curves by name.</summary>
    public static bool operator !=(NamedCurve left, NamedCurve right) => !left.Equals(right);
}
