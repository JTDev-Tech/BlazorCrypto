namespace BlazorCrypto.Messaging;

/// <summary>
/// A set of algorithms used for a message and for the identities that exchange it. Every sealed message
/// carries its suite ID. See section 3 of docs/messaging-design.md.
/// </summary>
public sealed class CipherSuite : IEquatable<CipherSuite>
{
    private CipherSuite(
        byte id,
        string name,
        int publicKeyLength,
        IKeyPairGenAlgorithm signingKeyGen,
        IKeyImportAlgorithm signingKeyImport,
        ISignAlgorithm signAlgorithm,
        IKeyPairGenAlgorithm agreementKeyGen,
        IKeyImportAlgorithm agreementKeyImport,
        Func<CryptoKey, IKeyDeriveAlgorithm> agreementParams)
    {
        Id = id;
        Name = name;
        SigningKeyLength = publicKeyLength;
        AgreementKeyLength = publicKeyLength;
        SigningKeyGen = signingKeyGen;
        SigningKeyImport = signingKeyImport;
        SignAlgorithm = signAlgorithm;
        AgreementKeyGen = agreementKeyGen;
        AgreementKeyImport = agreementKeyImport;
        this.agreementParams = agreementParams;
    }

    private readonly Func<CryptoKey, IKeyDeriveAlgorithm> agreementParams;

    /// <summary>
    /// Suite <c>0x01</c>, the default: X25519, Ed25519, HKDF-SHA-256 and AES-256-GCM.
    /// Needs Chrome/Edge 137+, Firefox 130+ or Safari 17+.
    /// </summary>
    public static CipherSuite X25519Ed25519 { get; } = new(
        0x01,
        "X25519Ed25519",
        publicKeyLength: 32,
        NamedAlgorithm.Ed25519,
        NamedAlgorithm.Ed25519,
        NamedAlgorithm.Ed25519,
        NamedAlgorithm.X25519,
        NamedAlgorithm.X25519,
        EcdhKeyDeriveParams.X25519);

    /// <summary>
    /// Suite <c>0x02</c>: ECDH P-256, ECDSA P-256 with SHA-256, HKDF-SHA-256 and AES-256-GCM.
    /// Works in every browser that runs Blazor WebAssembly.
    /// </summary>
    public static CipherSuite P256 { get; } = new(
        0x02,
        "P256",
        publicKeyLength: 65, // uncompressed: 0x04 || x || y
        EcKeyGenParams.Ecdsa(NamedCurve.P256),
        EcKeyImportParams.Ecdsa(NamedCurve.P256),
        new EcdsaParams(DigestAlgorithm.Sha256),
        EcKeyGenParams.Ecdh(NamedCurve.P256),
        EcKeyImportParams.Ecdh(NamedCurve.P256),
        publicKey => new EcdhKeyDeriveParams(publicKey));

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

    /// <summary>The length of a signature: 64 bytes in both suites (Ed25519, and ECDSA's <c>r || s</c>).</summary>
    internal int SignatureLength { get; } = 64;

    /// <summary>The length of the shared secret, in bits: 256 in both suites.</summary>
    internal int SharedSecretBits { get; } = 256;

    /// <summary>Generates a signing key pair.</summary>
    internal IKeyPairGenAlgorithm SigningKeyGen { get; }

    /// <summary>Imports a signing key: a raw public key, or a wrapped pkcs8 private key.</summary>
    internal IKeyImportAlgorithm SigningKeyImport { get; }

    /// <summary>Signs and verifies.</summary>
    internal ISignAlgorithm SignAlgorithm { get; }

    /// <summary>Generates an agreement key pair.</summary>
    internal IKeyPairGenAlgorithm AgreementKeyGen { get; }

    /// <summary>Imports an agreement key: a raw public key, or a wrapped pkcs8 private key.</summary>
    internal IKeyImportAlgorithm AgreementKeyImport { get; }

    /// <summary>The <c>deriveBits</c> parameters for agreeing with <paramref name="publicKey"/>.</summary>
    internal IKeyDeriveAlgorithm AgreementParams(CryptoKey publicKey) => agreementParams(publicKey);

    /// <summary>Gets the suite with the given ID.</summary>
    /// <exception cref="UnsupportedSuiteException">The ID is unknown.</exception>
    public static CipherSuite FromId(byte id) => id switch
    {
        0x01 => X25519Ed25519,
        0x02 => P256,
        _ => throw new UnsupportedSuiteException($"Unknown cipher suite 0x{id:x2}."),
    };

    /// <summary>
    /// Checks whether the current browser supports every algorithm of this suite, by generating a throwaway key pair
    /// of each kind. <see cref="P256"/> is supported everywhere Blazor WebAssembly runs; <see cref="X25519Ed25519"/>
    /// needs a recent browser.
    /// </summary>
    /// <param name="subtle">The browser's <c>crypto.subtle</c>.</param>
    public async Task<bool> IsSupportedAsync(ISubtleCrypto subtle)
    {
        ArgumentNullException.ThrowIfNull(subtle);
        try
        {
            using CryptoKeyPair signing = await subtle.GenerateKeyAsync(SigningKeyGen, false, KeyUsages.Sign | KeyUsages.Verify).ConfigureAwait(false);
            using CryptoKeyPair agreement = await subtle.GenerateKeyAsync(AgreementKeyGen, false, KeyUsages.DeriveBits).ConfigureAwait(false);
            return true;
        }
        catch (WebCryptoException)
        {
            return false;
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
