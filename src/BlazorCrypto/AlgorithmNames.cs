namespace BlazorCrypto;

/// <summary>The Web Crypto names of the algorithms this library knows about.</summary>
public static class AlgorithmNames
{
    /// <summary><c>"RSASSA-PKCS1-v1_5"</c></summary>
    public const string RsaSsaPkcs1V15 = "RSASSA-PKCS1-v1_5";

    /// <summary><c>"RSA-PSS"</c></summary>
    public const string RsaPss = "RSA-PSS";

    /// <summary><c>"RSA-OAEP"</c></summary>
    public const string RsaOaep = "RSA-OAEP";

    /// <summary><c>"ECDSA"</c></summary>
    public const string Ecdsa = "ECDSA";

    /// <summary><c>"ECDH"</c></summary>
    public const string Ecdh = "ECDH";

    /// <summary><c>"Ed25519"</c></summary>
    public const string Ed25519 = "Ed25519";

    /// <summary><c>"X25519"</c></summary>
    public const string X25519 = "X25519";

    /// <summary><c>"AES-CTR"</c></summary>
    public const string AesCtr = "AES-CTR";

    /// <summary><c>"AES-CBC"</c></summary>
    public const string AesCbc = "AES-CBC";

    /// <summary><c>"AES-GCM"</c></summary>
    public const string AesGcm = "AES-GCM";

    /// <summary><c>"AES-KW"</c></summary>
    public const string AesKw = "AES-KW";

    /// <summary><c>"HMAC"</c></summary>
    public const string Hmac = "HMAC";

    /// <summary><c>"HKDF"</c></summary>
    public const string Hkdf = "HKDF";

    /// <summary><c>"PBKDF2"</c></summary>
    public const string Pbkdf2 = "PBKDF2";

    /// <summary><c>"SHA-1"</c></summary>
    public const string Sha1 = "SHA-1";

    /// <summary><c>"SHA-256"</c></summary>
    public const string Sha256 = "SHA-256";

    /// <summary><c>"SHA-384"</c></summary>
    public const string Sha384 = "SHA-384";

    /// <summary><c>"SHA-512"</c></summary>
    public const string Sha512 = "SHA-512";
}
