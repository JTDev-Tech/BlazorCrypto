namespace BlazorCrypto.Messaging;

/// <summary>
/// A set of algorithms used for a message and for the identities that exchange it. Every sealed message
/// carries its suite ID. See section 3 of docs/messaging-design.md.
/// </summary>
public sealed class CipherSuite : IEquatable<CipherSuite>
{
    private CipherSuite(byte id, string name, int signingKeyLength, int agreementKeyLength, int signatureLength, bool isImplemented)
    {
        Id = id;
        Name = name;
        SigningKeyLength = signingKeyLength;
        AgreementKeyLength = agreementKeyLength;
        SignatureLength = signatureLength;
        IsImplemented = isImplemented;
    }

    /// <summary>
    /// Suite <c>0x01</c>, the default: X25519, Ed25519, HKDF-SHA-256 and AES-256-GCM.
    /// Needs Chrome/Edge 137+, Firefox 130+ or Safari 17+.
    /// </summary>
    public static CipherSuite X25519Ed25519 { get; } = new(0x01, "X25519Ed25519", 32, 32, 64, isImplemented: true);

    /// <summary>
    /// Suite <c>0x02</c>: ECDH P-256, ECDSA P-256 with SHA-256, HKDF-SHA-256 and AES-256-GCM.
    /// Works in every browser that runs Blazor WebAssembly.
    /// </summary>
    public static CipherSuite P256 { get; } = new(0x02, "P256", 65, 65, 64, isImplemented: false);

    /// <summary>The suites this version of the library supports.</summary>
    public static IReadOnlyList<CipherSuite> All { get; } = [X25519Ed25519, P256];

    /// <summary>The suite ID written in messages and public identities.</summary>
    public byte Id { get; }

    /// <summary>The suite's name.</summary>
    public string Name { get; }

    /// <summary>The length of a raw signing public key.</summary>
    internal int SigningKeyLength { get; }

    /// <summary>The length of a raw agreement public key, which is also the ephemeral key in a message header.</summary>
    internal int AgreementKeyLength { get; }

    /// <summary>The length of a signature.</summary>
    internal int SignatureLength { get; }

    /// <summary>Whether this version of the library can create identities and seal and open messages in this suite.</summary>
    internal bool IsImplemented { get; }

    /// <summary>Gets the suite with the given ID.</summary>
    /// <exception cref="UnsupportedSuiteException">The ID is unknown.</exception>
    public static CipherSuite FromId(byte id) => id switch
    {
        0x01 => X25519Ed25519,
        0x02 => P256,
        _ => throw new UnsupportedSuiteException($"Unknown cipher suite 0x{id:x2}."),
    };

    /// <summary>
    /// Checks whether identities of this suite can be used in the current browser: the browser supports every
    /// algorithm of the suite, and so does this version of the library.
    /// </summary>
    /// <param name="subtle">The browser's <c>crypto.subtle</c>.</param>
    /// <remarks>Suite <see cref="P256"/> is not implemented yet, so it always returns <see langword="false"/> for it.</remarks>
    public async Task<bool> IsSupportedAsync(ISubtleCrypto subtle)
    {
        ArgumentNullException.ThrowIfNull(subtle);
        if (!IsImplemented)
        {
            return false;
        }

        try
        {
            using CryptoKeyPair signing = await subtle.GenerateKeyAsync(NamedAlgorithm.Ed25519, false, KeyUsages.Sign | KeyUsages.Verify).ConfigureAwait(false);
            using CryptoKeyPair agreement = await subtle.GenerateKeyAsync(NamedAlgorithm.X25519, false, KeyUsages.DeriveBits).ConfigureAwait(false);
            return true;
        }
        catch (WebCryptoException)
        {
            return false;
        }
    }

    /// <summary>Throws if this version of the library cannot use the suite yet.</summary>
    internal void EnsureImplemented()
    {
        if (!IsImplemented)
        {
            throw new UnsupportedSuiteException($"Cipher suite {Name} is not supported by this version of BlazorCrypto.Messaging yet.");
        }
    }

    /// <inheritdoc/>
    public bool Equals(CipherSuite? other) => other is not null && other.Id == Id;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as CipherSuite);

    /// <inheritdoc/>
    public override int GetHashCode() => Id;

    /// <inheritdoc/>
    public override string ToString() => Name;
}
