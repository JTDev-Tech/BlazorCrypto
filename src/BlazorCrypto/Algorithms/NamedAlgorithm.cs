namespace BlazorCrypto;

/// <summary>
/// An algorithm identified only by its name, i.e. a plain Web Crypto <c>Algorithm</c> dictionary
/// (<c>{ name: "..." }</c>). Used where an algorithm takes no extra parameters, such as signing with
/// HMAC or Ed25519, importing an AES or PBKDF2 key, or wrapping with AES-KW.
/// </summary>
/// <remarks>
/// It is accepted by every operation whose parameters can be name-only, so the browser, not the
/// compiler, rejects a name that does not apply to the operation (with a <see cref="WebCryptoException"/>).
/// The constructor can also be used for algorithm names this library does not define yet.
/// </remarks>
public sealed class NamedAlgorithm : Algorithm,
    ISignAlgorithm, IKeyPairGenAlgorithm, IKeyImportAlgorithm, IWrapAlgorithm, IDerivedKeyAlgorithm
{
    /// <summary>Creates a name-only algorithm.</summary>
    /// <param name="name">The Web Crypto algorithm name.</param>
    public NamedAlgorithm(string name) : base(name)
    {
    }

    /// <summary><c>RSASSA-PKCS1-v1_5</c>: for signing and verifying.</summary>
    public static NamedAlgorithm RsaSsaPkcs1V15 { get; } = new(AlgorithmNames.RsaSsaPkcs1V15);

    /// <summary><c>HMAC</c>: for signing and verifying.</summary>
    public static NamedAlgorithm Hmac { get; } = new(AlgorithmNames.Hmac);

    /// <summary><c>Ed25519</c>: for generating, importing, signing and verifying.</summary>
    public static NamedAlgorithm Ed25519 { get; } = new(AlgorithmNames.Ed25519);

    /// <summary><c>X25519</c>: for generating and importing. Use <see cref="EcdhKeyDeriveParams.X25519"/> to derive.</summary>
    public static NamedAlgorithm X25519 { get; } = new(AlgorithmNames.X25519);

    /// <summary><c>AES-CTR</c>: for importing.</summary>
    public static NamedAlgorithm AesCtr { get; } = new(AlgorithmNames.AesCtr);

    /// <summary><c>AES-CBC</c>: for importing.</summary>
    public static NamedAlgorithm AesCbc { get; } = new(AlgorithmNames.AesCbc);

    /// <summary><c>AES-GCM</c>: for importing.</summary>
    public static NamedAlgorithm AesGcm { get; } = new(AlgorithmNames.AesGcm);

    /// <summary><c>AES-KW</c>: for importing, and for wrapping and unwrapping keys.</summary>
    public static NamedAlgorithm AesKw { get; } = new(AlgorithmNames.AesKw);

    /// <summary><c>HKDF</c>: for importing a base key for <see cref="HkdfParams"/>.</summary>
    public static NamedAlgorithm Hkdf { get; } = new(AlgorithmNames.Hkdf);

    /// <summary><c>PBKDF2</c>: for importing a base key (password) for <see cref="Pbkdf2Params"/>.</summary>
    public static NamedAlgorithm Pbkdf2 { get; } = new(AlgorithmNames.Pbkdf2);
}
