namespace BlazorCrypto;

/// <summary>
/// Low-level cryptographic primitives, implemented by the browser. Mirrors the Web Crypto
/// <c>SubtleCrypto</c> interface (<c>crypto.subtle</c>); each method maps to the JavaScript method of the same name.
/// </summary>
/// <remarks>
/// <para>
/// Binary results that are <c>ArrayBuffer</c>s in JavaScript are returned as <c>byte[]</c>.
/// Failures in the browser are thrown as <see cref="WebCryptoException"/>.
/// </para>
/// <para>
/// Web Crypto operations cannot be cancelled once started, so these methods take no <see cref="CancellationToken"/>.
/// </para>
/// </remarks>
public interface ISubtleCrypto
{
    /// <summary>Encrypts <paramref name="data"/> (<c>encrypt</c>).</summary>
    /// <param name="algorithm">The algorithm and its parameters: <see cref="AesGcmParams"/>, <see cref="AesCbcParams"/>, <see cref="AesCtrParams"/> or <see cref="RsaOaepParams"/>.</param>
    /// <param name="key">The key, with the <see cref="KeyUsages.Encrypt"/> usage.</param>
    /// <param name="data">The plaintext.</param>
    /// <returns>The ciphertext. For AES-GCM the authentication tag is appended.</returns>
    Task<byte[]> EncryptAsync(IEncryptAlgorithm algorithm, CryptoKey key, ReadOnlyMemory<byte> data);

    /// <summary>Decrypts <paramref name="data"/> (<c>decrypt</c>).</summary>
    /// <param name="algorithm">The same algorithm and parameters used to encrypt.</param>
    /// <param name="key">The key, with the <see cref="KeyUsages.Decrypt"/> usage.</param>
    /// <param name="data">The ciphertext.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="WebCryptoException">With <see cref="WebCryptoException.Name"/> <c>"OperationError"</c> when decryption or authentication fails.</exception>
    Task<byte[]> DecryptAsync(IEncryptAlgorithm algorithm, CryptoKey key, ReadOnlyMemory<byte> data);

    /// <summary>Signs <paramref name="data"/> (<c>sign</c>).</summary>
    /// <param name="algorithm">
    /// The algorithm: <see cref="NamedAlgorithm.Hmac"/>, <see cref="NamedAlgorithm.RsaSsaPkcs1V15"/>,
    /// <see cref="NamedAlgorithm.Ed25519"/>, <see cref="RsaPssParams"/> or <see cref="EcdsaParams"/>.
    /// </param>
    /// <param name="key">The key, with the <see cref="KeyUsages.Sign"/> usage.</param>
    /// <param name="data">The data to sign.</param>
    /// <returns>The signature or MAC.</returns>
    Task<byte[]> SignAsync(ISignAlgorithm algorithm, CryptoKey key, ReadOnlyMemory<byte> data);

    /// <summary>Verifies a signature (<c>verify</c>).</summary>
    /// <param name="algorithm">The same algorithm and parameters used to sign.</param>
    /// <param name="key">The key, with the <see cref="KeyUsages.Verify"/> usage.</param>
    /// <param name="signature">The signature to check.</param>
    /// <param name="data">The data that was signed.</param>
    /// <returns><see langword="true"/> if the signature is valid.</returns>
    Task<bool> VerifyAsync(ISignAlgorithm algorithm, CryptoKey key, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> data);

    /// <summary>Hashes <paramref name="data"/> (<c>digest</c>).</summary>
    /// <param name="algorithm">The hash algorithm, e.g. <see cref="DigestAlgorithm.Sha256"/>.</param>
    /// <param name="data">The data to hash.</param>
    /// <returns>The digest.</returns>
    Task<byte[]> DigestAsync(DigestAlgorithm algorithm, ReadOnlyMemory<byte> data);

    /// <summary>Generates a secret key (<c>generateKey</c>).</summary>
    /// <param name="algorithm">The algorithm: <see cref="AesKeyGenParams"/> or <see cref="HmacKeyGenParams"/>.</param>
    /// <param name="extractable">Whether the key can later be exported or wrapped.</param>
    /// <param name="keyUsages">The operations the key may be used for.</param>
    /// <returns>The new key.</returns>
    Task<CryptoKey> GenerateKeyAsync(ISecretKeyGenAlgorithm algorithm, bool extractable, KeyUsages keyUsages);

    /// <summary>Generates an asymmetric key pair (<c>generateKey</c>).</summary>
    /// <param name="algorithm">
    /// The algorithm: <see cref="RsaHashedKeyGenParams"/>, <see cref="EcKeyGenParams"/>,
    /// <see cref="NamedAlgorithm.Ed25519"/> or <see cref="NamedAlgorithm.X25519"/>.
    /// </param>
    /// <param name="extractable">Whether the private key can later be exported or wrapped. The public key is always extractable.</param>
    /// <param name="keyUsages">The operations the keys may be used for; the browser gives each key the usages that apply to it.</param>
    /// <returns>The new key pair.</returns>
    Task<CryptoKeyPair> GenerateKeyAsync(IKeyPairGenAlgorithm algorithm, bool extractable, KeyUsages keyUsages);

    /// <summary>Derives a key from a base key (<c>deriveKey</c>).</summary>
    /// <param name="algorithm">The derivation: <see cref="EcdhKeyDeriveParams"/>, <see cref="HkdfParams"/> or <see cref="Pbkdf2Params"/>.</param>
    /// <param name="baseKey">The base key, with the <see cref="KeyUsages.DeriveKey"/> usage.</param>
    /// <param name="derivedKeyType">The key to make: <see cref="AesKeyGenParams"/> or <see cref="HmacImportParams"/>.</param>
    /// <param name="extractable">Whether the derived key can be exported or wrapped.</param>
    /// <param name="keyUsages">The operations the derived key may be used for.</param>
    /// <returns>The derived key.</returns>
    Task<CryptoKey> DeriveKeyAsync(IKeyDeriveAlgorithm algorithm, CryptoKey baseKey, IDerivedKeyAlgorithm derivedKeyType, bool extractable, KeyUsages keyUsages);

    /// <summary>Derives bits from a base key (<c>deriveBits</c>).</summary>
    /// <param name="algorithm">The derivation: <see cref="EcdhKeyDeriveParams"/>, <see cref="HkdfParams"/> or <see cref="Pbkdf2Params"/>.</param>
    /// <param name="baseKey">The base key, with the <see cref="KeyUsages.DeriveBits"/> usage.</param>
    /// <param name="length">
    /// The number of bits to derive, a multiple of 8. Required for HKDF and PBKDF2;
    /// for ECDH and X25519 <see langword="null"/> returns the whole shared secret.
    /// </param>
    /// <returns>The derived bits.</returns>
    Task<byte[]> DeriveBitsAsync(IKeyDeriveAlgorithm algorithm, CryptoKey baseKey, int? length);

    /// <summary>Imports a key from binary key data (<c>importKey</c>).</summary>
    /// <param name="format"><see cref="KeyFormat.Raw"/>, <see cref="KeyFormat.Pkcs8"/> or <see cref="KeyFormat.Spki"/>.</param>
    /// <param name="keyData">The key data.</param>
    /// <param name="algorithm">
    /// The algorithm: <see cref="RsaHashedImportParams"/>, <see cref="EcKeyImportParams"/>, <see cref="HmacImportParams"/>,
    /// or a <see cref="NamedAlgorithm"/> for AES, PBKDF2, HKDF, Ed25519 and X25519.
    /// </param>
    /// <param name="extractable">Whether the key can later be exported or wrapped.</param>
    /// <param name="keyUsages">The operations the key may be used for.</param>
    /// <returns>The imported key.</returns>
    /// <exception cref="ArgumentException"><paramref name="format"/> is <see cref="KeyFormat.Jwk"/>.</exception>
    Task<CryptoKey> ImportKeyAsync(KeyFormat format, ReadOnlyMemory<byte> keyData, IKeyImportAlgorithm algorithm, bool extractable, KeyUsages keyUsages);

    /// <summary>Imports a key from a JSON Web Key (<c>importKey</c> with format <c>"jwk"</c>).</summary>
    /// <param name="keyData">The key.</param>
    /// <param name="algorithm">The algorithm, as for the binary overload.</param>
    /// <param name="extractable">Whether the key can later be exported or wrapped.</param>
    /// <param name="keyUsages">The operations the key may be used for.</param>
    /// <returns>The imported key.</returns>
    Task<CryptoKey> ImportKeyAsync(JsonWebKey keyData, IKeyImportAlgorithm algorithm, bool extractable, KeyUsages keyUsages);

    /// <summary>Exports a key as binary key data (<c>exportKey</c>).</summary>
    /// <param name="format"><see cref="KeyFormat.Raw"/>, <see cref="KeyFormat.Pkcs8"/> or <see cref="KeyFormat.Spki"/>.</param>
    /// <param name="key">An extractable key.</param>
    /// <returns>The key data.</returns>
    /// <exception cref="ArgumentException"><paramref name="format"/> is <see cref="KeyFormat.Jwk"/>; use <see cref="ExportJwkAsync"/>.</exception>
    Task<byte[]> ExportKeyAsync(KeyFormat format, CryptoKey key);

    /// <summary>Exports a key as a JSON Web Key (<c>exportKey</c> with format <c>"jwk"</c>).</summary>
    /// <param name="key">An extractable key.</param>
    /// <returns>The key.</returns>
    Task<JsonWebKey> ExportJwkAsync(CryptoKey key);

    /// <summary>Exports a key and encrypts it with another key (<c>wrapKey</c>).</summary>
    /// <param name="format">The format to export the key in before encrypting it; <see cref="KeyFormat.Jwk"/> is allowed.</param>
    /// <param name="key">The extractable key to wrap.</param>
    /// <param name="wrappingKey">The key to encrypt with, with the <see cref="KeyUsages.WrapKey"/> usage.</param>
    /// <param name="wrapAlgorithm">The algorithm: <see cref="NamedAlgorithm.AesKw"/> or an encryption algorithm.</param>
    /// <returns>The wrapped key.</returns>
    Task<byte[]> WrapKeyAsync(KeyFormat format, CryptoKey key, CryptoKey wrappingKey, IWrapAlgorithm wrapAlgorithm);

    /// <summary>Decrypts a wrapped key and imports it (<c>unwrapKey</c>).</summary>
    /// <param name="format">The format the key was exported in before wrapping.</param>
    /// <param name="wrappedKey">The wrapped key.</param>
    /// <param name="unwrappingKey">The key to decrypt with, with the <see cref="KeyUsages.UnwrapKey"/> usage.</param>
    /// <param name="unwrapAlgorithm">The algorithm used to wrap.</param>
    /// <param name="unwrappedKeyAlgorithm">The algorithm of the key being unwrapped, as for <c>ImportKeyAsync</c>.</param>
    /// <param name="extractable">Whether the unwrapped key can be exported or wrapped.</param>
    /// <param name="keyUsages">The operations the unwrapped key may be used for.</param>
    /// <returns>The unwrapped key.</returns>
    Task<CryptoKey> UnwrapKeyAsync(
        KeyFormat format,
        ReadOnlyMemory<byte> wrappedKey,
        CryptoKey unwrappingKey,
        IWrapAlgorithm unwrapAlgorithm,
        IKeyImportAlgorithm unwrappedKeyAlgorithm,
        bool extractable,
        KeyUsages keyUsages);
}
