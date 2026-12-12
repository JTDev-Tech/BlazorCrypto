namespace BlazorCrypto;

/// <summary>
/// The data format of a key passed to or returned from
/// <see cref="ISubtleCrypto.ImportKeyAsync(KeyFormat, ReadOnlyMemory{byte}, IKeyImportAlgorithm, bool, KeyUsages)"/>,
/// <see cref="ISubtleCrypto.ExportKeyAsync"/>, <see cref="ISubtleCrypto.WrapKeyAsync"/> and
/// <see cref="ISubtleCrypto.UnwrapKeyAsync"/>. Mirrors the Web Crypto <c>KeyFormat</c> enumeration.
/// </summary>
public enum KeyFormat
{
    /// <summary><c>"raw"</c>: unformatted key bytes (secret keys, or EC / Ed25519 / X25519 public keys).</summary>
    Raw,

    /// <summary><c>"pkcs8"</c>: a DER-encoded PKCS #8 <c>PrivateKeyInfo</c>.</summary>
    Pkcs8,

    /// <summary><c>"spki"</c>: a DER-encoded X.509 <c>SubjectPublicKeyInfo</c>.</summary>
    Spki,

    /// <summary>
    /// <c>"jwk"</c>: a JSON Web Key. Use the <see cref="JsonWebKey"/> overloads to import or export,
    /// this value is only used directly with <see cref="ISubtleCrypto.WrapKeyAsync"/> and <see cref="ISubtleCrypto.UnwrapKeyAsync"/>.
    /// </summary>
    Jwk,
}
