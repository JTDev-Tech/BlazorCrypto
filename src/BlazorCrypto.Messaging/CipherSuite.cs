namespace BlazorCrypto.Messaging;

/// <summary>
/// A set of algorithms used for a message and for the identities that exchange it. Every sealed message
/// carries its suite ID. See section 3 of docs/messaging-design.md.
/// </summary>
public sealed class CipherSuite : IEquatable<CipherSuite>
{
    private CipherSuite(byte id, string name)
    {
        Id = id;
        Name = name;
    }

    /// <summary>
    /// Suite <c>0x01</c>, the default: X25519, Ed25519, HKDF-SHA-256 and AES-256-GCM.
    /// Needs Chrome/Edge 137+, Firefox 130+ or Safari 17+.
    /// </summary>
    public static CipherSuite X25519Ed25519 { get; } = new(0x01, "X25519Ed25519");

    /// <summary>
    /// Suite <c>0x02</c>: ECDH P-256, ECDSA P-256 with SHA-256, HKDF-SHA-256 and AES-256-GCM.
    /// Works in every browser that runs Blazor WebAssembly.
    /// </summary>
    public static CipherSuite P256 { get; } = new(0x02, "P256");

    /// <summary>The suites this version of the library supports.</summary>
    public static IReadOnlyList<CipherSuite> All { get; } = [X25519Ed25519, P256];

    /// <summary>The suite ID written in messages and public identities.</summary>
    public byte Id { get; }

    /// <summary>The suite's name.</summary>
    public string Name { get; }

    /// <summary>Gets the suite with the given ID.</summary>
    /// <exception cref="UnsupportedSuiteException">The ID is unknown.</exception>
    public static CipherSuite FromId(byte id) => throw new NotImplementedException();

    /// <summary>Checks whether the current browser supports every algorithm of this suite.</summary>
    /// <param name="subtle">The browser's <c>crypto.subtle</c>.</param>
    public Task<bool> IsSupportedAsync(ISubtleCrypto subtle) => throw new NotImplementedException();

    /// <inheritdoc/>
    public bool Equals(CipherSuite? other) => other is not null && other.Id == Id;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as CipherSuite);

    /// <inheritdoc/>
    public override int GetHashCode() => Id;

    /// <inheritdoc/>
    public override string ToString() => Name;
}
