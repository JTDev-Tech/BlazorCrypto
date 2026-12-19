using System.Text;

namespace BlazorCrypto.BrowserTests.App;

/// <summary>
/// Tests that run against the browser's real Web Crypto implementation. Known-answer tests use the
/// published vectors from the referenced RFCs / NIST documents.
/// </summary>
internal sealed class WebCryptoTests(ICrypto crypto)
{
    private ISubtleCrypto Subtle => crypto.Subtle;

    public IEnumerable<(string Name, Func<Task> Test)> All()
    {
        yield return ("getRandomValues fills the buffer", GetRandomValues);
        yield return ("getRandomValues over 65536 bytes throws QuotaExceededError", GetRandomValuesQuota);
        yield return ("randomUUID returns a version 4 UUID", RandomUuid);
        yield return ("digest: SHA-1/256/384/512 known answers", Digest);
        yield return ("AES-GCM: NIST test case 2 (known answer)", AesGcmKnownAnswer);
        yield return ("AES-GCM: round trip with additional data and tag length", AesGcmRoundTrip);
        yield return ("AES-GCM: tampered ciphertext throws OperationError", AesGcmTampered);
        yield return ("AES-CBC: round trip", AesCbcRoundTrip);
        yield return ("AES-CTR: round trip", AesCtrRoundTrip);
        yield return ("AES key: properties and JWK export", AesKeyProperties);
        yield return ("HMAC: RFC 4231 test case 2 (known answer)", HmacKnownAnswer);
        yield return ("HMAC: generated key sign/verify and algorithm", HmacGenerate);
        yield return ("RSA-OAEP: round trip with label and key algorithm", RsaOaep);
        yield return ("RSA-PSS: sign/verify and SPKI/PKCS#8 export-import", RsaPss);
        yield return ("RSASSA-PKCS1-v1_5: sign/verify and JWK import", RsaSsaPkcs1V15);
        yield return ("ECDSA: P-256 sign/verify, raw and JWK export", Ecdsa);
        yield return ("ECDH: both sides derive the same bits and key", Ecdh);
        yield return ("Ed25519: RFC 8032 test 1 (known answer)", Ed25519KnownAnswer);
        yield return ("Ed25519: generated key sign/verify", Ed25519Generate);
        yield return ("X25519: RFC 7748 shared secret (known answer)", X25519KnownAnswer);
        yield return ("X25519: generated keys agree", X25519Generate);
        yield return ("HKDF: RFC 5869 test case 1 (known answer)", HkdfKnownAnswer);
        yield return ("PBKDF2: RFC 6070 (known answer)", Pbkdf2KnownAnswer);
        yield return ("PBKDF2: deriveKey to AES-GCM", Pbkdf2DeriveKey);
        yield return ("AES-KW: RFC 3394 wrap (known answer) and unwrap", AesKwKnownAnswer);
        yield return ("wrapKey/unwrapKey: JWK format with AES-GCM", WrapJwkWithAesGcm);
        yield return ("errors: InvalidAccessError, NotSupportedError, DataError", Errors);
        yield return ("errors: argument validation in C#", ArgumentValidation);
        yield return ("CryptoKey: disposed keys throw ObjectDisposedException", DisposedKey);
        yield return ("CryptoKey: FromJSObject and ToJSObject", JSObjectRoundTrip);
    }

    private static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    private static byte[] Hex(string hex) => Convert.FromHexString(hex.Replace(" ", "", StringComparison.Ordinal));

    private Task GetRandomValues()
    {
        var buffer = new byte[64];
        crypto.GetRandomValues(buffer);
        Check.True(buffer.Any(b => b != 0), "Random buffer was all zero.");

        // A slice of a larger buffer: only the slice is written.
        var large = new byte[96];
        crypto.GetRandomValues(large.AsSpan(16, 64));
        Check.True(large.AsSpan(0, 16).IndexOfAnyExcept((byte)0) < 0, "Bytes before the slice were written.");
        Check.True(large.AsSpan(80).IndexOfAnyExcept((byte)0) < 0, "Bytes after the slice were written.");
        Check.True(large.AsSpan(16, 64).IndexOfAnyExcept((byte)0) >= 0, "The slice was not written.");

        crypto.GetRandomValues(new byte[65536]);
        crypto.GetRandomValues([]);
        return Task.CompletedTask;
    }

    private Task GetRandomValuesQuota()
    {
        var ex = Check.Throws<WebCryptoException>(() => crypto.GetRandomValues(new byte[65537]));
        Check.Equal("QuotaExceededError", ex.Name);
        return Task.CompletedTask;
    }

    private Task RandomUuid()
    {
        var a = crypto.RandomUuid();
        var b = crypto.RandomUuid();
        Check.True(a != b, "Two UUIDs were equal.");
        Check.Equal(4, a.Version, "UUID version");
        return Task.CompletedTask;
    }

    private async Task Digest()
    {
        var abc = Utf8("abc");
        Check.Hex("a9993e364706816aba3e25717850c26c9cd0d89d", await Subtle.DigestAsync(DigestAlgorithm.Sha1, abc));
        Check.Hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", await Subtle.DigestAsync(DigestAlgorithm.Sha256, abc));
        Check.Hex(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            await Subtle.DigestAsync(DigestAlgorithm.Sha384, abc));
        Check.Hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            await Subtle.DigestAsync(DigestAlgorithm.Sha512, abc));

        // Empty input, and a slice of a larger array.
        Check.Hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", await Subtle.DigestAsync(DigestAlgorithm.Sha256, ReadOnlyMemory<byte>.Empty));
        var padded = Utf8("xxabcxx");
        Check.Hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", await Subtle.DigestAsync(DigestAlgorithm.Sha256, padded.AsMemory(2, 3)));

        // Names are case-insensitive in Web Crypto.
        Check.Hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", await Subtle.DigestAsync(new DigestAlgorithm("sha-256"), abc));
    }

    private async Task AesGcmKnownAnswer()
    {
        // "The Galois/Counter Mode of Operation (GCM)", McGrew & Viega, test case 2.
        using var key = await Subtle.ImportKeyAsync(KeyFormat.Raw, new byte[16], NamedAlgorithm.AesGcm, false, KeyUsages.Encrypt | KeyUsages.Decrypt);
        var result = await Subtle.EncryptAsync(new AesGcmParams(new byte[12]), key, new byte[16]);
        Check.Hex("0388dace60b6a392f328c2b971b2fe78" + "ab6e47d42cec13bdf53a67b21257bddf", result);

        var plain = await Subtle.DecryptAsync(new AesGcmParams(new byte[12]), key, result);
        Check.Bytes(new byte[16], plain);
    }

    private async Task AesGcmRoundTrip()
    {
        using var key = await Subtle.GenerateKeyAsync(AesKeyGenParams.AesGcm(256), false, KeyUsages.Encrypt | KeyUsages.Decrypt);
        var iv = new byte[12];
        crypto.GetRandomValues(iv);
        var algorithm = new AesGcmParams(iv) { AdditionalData = Utf8("header"), TagLength = 96 };

        var plaintext = Utf8("Hello, Web Crypto!");
        var ciphertext = await Subtle.EncryptAsync(algorithm, key, plaintext);
        Check.Equal(plaintext.Length + 12, ciphertext.Length, "ciphertext length (96-bit tag)");

        Check.Bytes(plaintext, await Subtle.DecryptAsync(algorithm, key, ciphertext));

        // Different additional data fails authentication.
        var otherAad = new AesGcmParams(iv) { AdditionalData = Utf8("HEADER"), TagLength = 96 };
        await Check.WebCryptoErrorAsync("OperationError", () => Subtle.DecryptAsync(otherAad, key, ciphertext));
    }

    private async Task AesGcmTampered()
    {
        using var key = await Subtle.GenerateKeyAsync(AesKeyGenParams.AesGcm(128), false, KeyUsages.Encrypt | KeyUsages.Decrypt);
        var algorithm = new AesGcmParams(new byte[12]);
        var ciphertext = await Subtle.EncryptAsync(algorithm, key, Utf8("secret"));
        ciphertext[0] ^= 1;
        await Check.WebCryptoErrorAsync("OperationError", () => Subtle.DecryptAsync(algorithm, key, ciphertext));
    }

    private async Task AesCbcRoundTrip()
    {
        using var key = await Subtle.GenerateKeyAsync(AesKeyGenParams.AesCbc(256), false, KeyUsages.Encrypt | KeyUsages.Decrypt);
        var iv = new byte[16];
        crypto.GetRandomValues(iv);
        var plaintext = Utf8("sixteen byte msg plus a bit more");
        var ciphertext = await Subtle.EncryptAsync(new AesCbcParams(iv), key, plaintext);
        Check.Equal(48, ciphertext.Length, "ciphertext length (PKCS#7 padded)");
        Check.Bytes(plaintext, await Subtle.DecryptAsync(new AesCbcParams(iv), key, ciphertext));
    }

    private async Task AesCtrRoundTrip()
    {
        using var key = await Subtle.GenerateKeyAsync(AesKeyGenParams.AesCtr(128), false, KeyUsages.Encrypt | KeyUsages.Decrypt);
        var counter = new byte[16];
        crypto.GetRandomValues(counter);
        var plaintext = Utf8("counter mode keeps the length");
        var ciphertext = await Subtle.EncryptAsync(new AesCtrParams(counter, 64), key, plaintext);
        Check.Equal(plaintext.Length, ciphertext.Length, "ciphertext length");
        Check.Bytes(plaintext, await Subtle.DecryptAsync(new AesCtrParams(counter, 64), key, ciphertext));
    }

    private async Task AesKeyProperties()
    {
        using var key = await Subtle.GenerateKeyAsync(AesKeyGenParams.AesGcm(256), true, KeyUsages.Encrypt | KeyUsages.Decrypt);
        Check.Equal(KeyType.Secret, key.Type);
        Check.Equal(true, key.Extractable);
        Check.Equal(KeyUsages.Encrypt | KeyUsages.Decrypt, key.Usages);
        Check.Equal(AlgorithmNames.AesGcm, key.Algorithm.Name);
        Check.True(key.Algorithm is AesKeyAlgorithm { Length: 256 }, $"Expected AesKeyAlgorithm(256), got {key.Algorithm.GetType().Name}.");

        var raw = await Subtle.ExportKeyAsync(KeyFormat.Raw, key);
        Check.Equal(32, raw.Length, "raw key length");

        var jwk = await Subtle.ExportJwkAsync(key);
        Check.Equal("oct", jwk.Kty);
        Check.Equal("A256GCM", jwk.Alg);
        Check.Equal(true, jwk.Ext);
        Check.Equal(raw.Length, Base64UrlDecode(jwk.K!).Length, "JWK k length");
        Check.True(jwk.KeyOps is { Count: 2 } ops && ops.Contains("encrypt") && ops.Contains("decrypt"), "JWK key_ops");

        using var reimported = await Subtle.ImportKeyAsync(jwk, NamedAlgorithm.AesGcm, true, KeyUsages.Encrypt);
        Check.Bytes(raw, await Subtle.ExportKeyAsync(KeyFormat.Raw, reimported));
        Check.Equal(KeyUsages.Encrypt, reimported.Usages);
    }

    private async Task HmacKnownAnswer()
    {
        using var key = await Subtle.ImportKeyAsync(KeyFormat.Raw, Utf8("Jefe"), new HmacImportParams(DigestAlgorithm.Sha256), false, KeyUsages.Sign | KeyUsages.Verify);
        var data = Utf8("what do ya want for nothing?");
        var mac = await Subtle.SignAsync(NamedAlgorithm.Hmac, key, data);
        Check.Hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", mac);
        Check.True(await Subtle.VerifyAsync(NamedAlgorithm.Hmac, key, mac, data), "MAC did not verify.");
    }

    private async Task HmacGenerate()
    {
        using var key = await Subtle.GenerateKeyAsync(new HmacKeyGenParams(DigestAlgorithm.Sha512), false, KeyUsages.Sign | KeyUsages.Verify);
        Check.True(
            key.Algorithm is HmacKeyAlgorithm { Length: 1024 } hmac && hmac.Hash == DigestAlgorithm.Sha512,
            $"Unexpected algorithm {key.Algorithm}.");

        var data = Utf8("message");
        var mac = await Subtle.SignAsync(NamedAlgorithm.Hmac, key, data);
        Check.Equal(64, mac.Length, "MAC length");
        Check.True(await Subtle.VerifyAsync(NamedAlgorithm.Hmac, key, mac, data), "MAC did not verify.");
        Check.True(!await Subtle.VerifyAsync(NamedAlgorithm.Hmac, key, mac, Utf8("massage")), "MAC verified for other data.");
    }

    private async Task RsaOaep()
    {
        using var pair = await Subtle.GenerateKeyAsync(RsaHashedKeyGenParams.RsaOaep(2048, DigestAlgorithm.Sha256), true, KeyUsages.Encrypt | KeyUsages.Decrypt);
        Check.Equal(KeyType.Public, pair.PublicKey.Type);
        Check.Equal(KeyType.Private, pair.PrivateKey.Type);
        Check.Equal(KeyUsages.Encrypt, pair.PublicKey.Usages, "public key usages");
        Check.Equal(KeyUsages.Decrypt, pair.PrivateKey.Usages, "private key usages");

        var rsa = pair.PublicKey.Algorithm as RsaHashedKeyAlgorithm
            ?? throw new CheckFailedException($"Expected RsaHashedKeyAlgorithm, got {pair.PublicKey.Algorithm.GetType().Name}.");
        Check.Equal(AlgorithmNames.RsaOaep, rsa.Name);
        Check.Equal(2048, rsa.ModulusLength);
        Check.Hex("010001", rsa.PublicExponent, "public exponent");
        Check.Equal(DigestAlgorithm.Sha256, rsa.Hash);

        var algorithm = new RsaOaepParams { Label = Utf8("label") };
        var ciphertext = await Subtle.EncryptAsync(algorithm, pair.PublicKey, Utf8("RSA secret"));
        Check.Equal(256, ciphertext.Length, "ciphertext length");
        Check.Bytes(Utf8("RSA secret"), await Subtle.DecryptAsync(algorithm, pair.PrivateKey, ciphertext));
        await Check.WebCryptoErrorAsync("OperationError", () => Subtle.DecryptAsync(new RsaOaepParams(), pair.PrivateKey, ciphertext));
    }

    private async Task RsaPss()
    {
        var (publicKey, privateKey) = await Subtle.GenerateKeyAsync(RsaHashedKeyGenParams.RsaPss(2048, DigestAlgorithm.Sha256), true, KeyUsages.Sign | KeyUsages.Verify);
        using (publicKey)
        using (privateKey)
        {
            var data = Utf8("signed by RSA-PSS");
            var signature = await Subtle.SignAsync(new RsaPssParams(32), privateKey, data);
            Check.True(await Subtle.VerifyAsync(new RsaPssParams(32), publicKey, signature, data), "Signature did not verify.");

            var spki = await Subtle.ExportKeyAsync(KeyFormat.Spki, publicKey);
            var pkcs8 = await Subtle.ExportKeyAsync(KeyFormat.Pkcs8, privateKey);
            Check.Equal(0x30, spki[0], "SPKI starts with a DER SEQUENCE");
            Check.Equal(0x30, pkcs8[0], "PKCS#8 starts with a DER SEQUENCE");

            using var importedPublic = await Subtle.ImportKeyAsync(KeyFormat.Spki, spki, RsaHashedImportParams.RsaPss(DigestAlgorithm.Sha256), true, KeyUsages.Verify);
            using var importedPrivate = await Subtle.ImportKeyAsync(KeyFormat.Pkcs8, pkcs8, RsaHashedImportParams.RsaPss(DigestAlgorithm.Sha256), false, KeyUsages.Sign);
            var signature2 = await Subtle.SignAsync(new RsaPssParams(32), importedPrivate, data);
            Check.True(await Subtle.VerifyAsync(new RsaPssParams(32), importedPublic, signature2, data), "Signature from imported key did not verify.");
            Check.Equal(false, importedPrivate.Extractable);
        }
    }

    private async Task RsaSsaPkcs1V15()
    {
        using var pair = await Subtle.GenerateKeyAsync(RsaHashedKeyGenParams.RsaSsaPkcs1V15(2048, DigestAlgorithm.Sha384), true, KeyUsages.Sign | KeyUsages.Verify);
        var data = Utf8("PKCS#1 v1.5");
        var signature = await Subtle.SignAsync(NamedAlgorithm.RsaSsaPkcs1V15, pair.PrivateKey, data);

        // Deterministic: signing twice gives the same signature.
        Check.Bytes(signature, await Subtle.SignAsync(NamedAlgorithm.RsaSsaPkcs1V15, pair.PrivateKey, data));

        var jwk = await Subtle.ExportJwkAsync(pair.PublicKey);
        Check.Equal("RSA", jwk.Kty);
        Check.Equal("RS384", jwk.Alg);
        Check.Equal("AQAB", jwk.E);

        using var imported = await Subtle.ImportKeyAsync(jwk, RsaHashedImportParams.RsaSsaPkcs1V15(DigestAlgorithm.Sha384), true, KeyUsages.Verify);
        Check.True(await Subtle.VerifyAsync(NamedAlgorithm.RsaSsaPkcs1V15, imported, signature, data), "Signature did not verify with JWK-imported key.");
    }

    private async Task Ecdsa()
    {
        using var pair = await Subtle.GenerateKeyAsync(EcKeyGenParams.Ecdsa(NamedCurve.P256), true, KeyUsages.Sign | KeyUsages.Verify);
        Check.True(
            pair.PrivateKey.Algorithm is EcKeyAlgorithm { Name: AlgorithmNames.Ecdsa } ec && ec.NamedCurve == NamedCurve.P256,
            $"Unexpected algorithm {pair.PrivateKey.Algorithm}.");

        var data = Utf8("ECDSA");
        var signature = await Subtle.SignAsync(new EcdsaParams(DigestAlgorithm.Sha256), pair.PrivateKey, data);
        Check.Equal(64, signature.Length, "P-256 signature length (r || s)");
        Check.True(await Subtle.VerifyAsync(new EcdsaParams(DigestAlgorithm.Sha256), pair.PublicKey, signature, data), "Signature did not verify.");

        var raw = await Subtle.ExportKeyAsync(KeyFormat.Raw, pair.PublicKey);
        Check.Equal(65, raw.Length, "uncompressed point length");
        Check.Equal(0x04, raw[0], "uncompressed point prefix");

        using var rawImported = await Subtle.ImportKeyAsync(KeyFormat.Raw, raw, EcKeyImportParams.Ecdsa(NamedCurve.P256), true, KeyUsages.Verify);
        Check.True(await Subtle.VerifyAsync(new EcdsaParams(DigestAlgorithm.Sha256), rawImported, signature, data), "Signature did not verify with raw-imported key.");

        var jwk = await Subtle.ExportJwkAsync(pair.PrivateKey);
        Check.Equal("EC", jwk.Kty);
        Check.Equal("P-256", jwk.Crv);
        Check.True(jwk.D is not null && jwk.X is not null && jwk.Y is not null, "JWK is missing d, x or y.");

        using var jwkImported = await Subtle.ImportKeyAsync(JsonWebKey.FromJson(jwk.ToJson()), EcKeyImportParams.Ecdsa(NamedCurve.P256), false, KeyUsages.Sign);
        var signature2 = await Subtle.SignAsync(new EcdsaParams(DigestAlgorithm.Sha256), jwkImported, data);
        Check.True(await Subtle.VerifyAsync(new EcdsaParams(DigestAlgorithm.Sha256), pair.PublicKey, signature2, data), "Signature from JWK-imported key did not verify.");
    }

    private async Task Ecdh()
    {
        using var alice = await Subtle.GenerateKeyAsync(EcKeyGenParams.Ecdh(NamedCurve.P384), false, KeyUsages.DeriveBits | KeyUsages.DeriveKey);
        using var bob = await Subtle.GenerateKeyAsync(EcKeyGenParams.Ecdh(NamedCurve.P384), false, KeyUsages.DeriveBits | KeyUsages.DeriveKey);
        Check.Equal(KeyUsages.None, alice.PublicKey.Usages, "ECDH public key usages");

        var aliceBits = await Subtle.DeriveBitsAsync(new EcdhKeyDeriveParams(bob.PublicKey), alice.PrivateKey, 384);
        var bobBits = await Subtle.DeriveBitsAsync(new EcdhKeyDeriveParams(alice.PublicKey), bob.PrivateKey, null);
        Check.Equal(48, aliceBits.Length, "shared secret length");
        Check.Bytes(aliceBits, bobBits, "shared secrets");

        using var aliceKey = await Subtle.DeriveKeyAsync(new EcdhKeyDeriveParams(bob.PublicKey), alice.PrivateKey, AesKeyGenParams.AesGcm(256), false, KeyUsages.Encrypt);
        using var bobKey = await Subtle.DeriveKeyAsync(new EcdhKeyDeriveParams(alice.PublicKey), bob.PrivateKey, AesKeyGenParams.AesGcm(256), false, KeyUsages.Decrypt);
        var iv = new byte[12];
        var ciphertext = await Subtle.EncryptAsync(new AesGcmParams(iv), aliceKey, Utf8("hi bob"));
        Check.Bytes(Utf8("hi bob"), await Subtle.DecryptAsync(new AesGcmParams(iv), bobKey, ciphertext));
    }

    private async Task Ed25519KnownAnswer()
    {
        // RFC 8032 section 7.1, TEST 1. PKCS#8 wraps the 32-byte seed: 302e020100300506032b657004220420 || seed.
        var pkcs8 = Hex("302e020100300506032b657004220420" + "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        var publicKeyBytes = Hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        const string expectedSignature =
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

        using var privateKey = await Subtle.ImportKeyAsync(KeyFormat.Pkcs8, pkcs8, NamedAlgorithm.Ed25519, false, KeyUsages.Sign);
        using var publicKey = await Subtle.ImportKeyAsync(KeyFormat.Raw, publicKeyBytes, NamedAlgorithm.Ed25519, true, KeyUsages.Verify);
        Check.Equal(AlgorithmNames.Ed25519, privateKey.Algorithm.Name);

        var signature = await Subtle.SignAsync(NamedAlgorithm.Ed25519, privateKey, ReadOnlyMemory<byte>.Empty);
        Check.Hex(expectedSignature, signature);
        Check.True(await Subtle.VerifyAsync(NamedAlgorithm.Ed25519, publicKey, signature, ReadOnlyMemory<byte>.Empty), "Signature did not verify.");
        Check.Bytes(publicKeyBytes, await Subtle.ExportKeyAsync(KeyFormat.Raw, publicKey), "exported public key");
    }

    private async Task Ed25519Generate()
    {
        using var pair = await Subtle.GenerateKeyAsync(NamedAlgorithm.Ed25519, true, KeyUsages.Sign | KeyUsages.Verify);
        var data = Utf8("Edwards");
        var signature = await Subtle.SignAsync(NamedAlgorithm.Ed25519, pair.PrivateKey, data);
        Check.Equal(64, signature.Length, "signature length");
        Check.True(await Subtle.VerifyAsync(NamedAlgorithm.Ed25519, pair.PublicKey, signature, data), "Signature did not verify.");

        var jwk = await Subtle.ExportJwkAsync(pair.PublicKey);
        Check.Equal("OKP", jwk.Kty);
        Check.Equal("Ed25519", jwk.Crv);
    }

    private async Task X25519KnownAnswer()
    {
        // RFC 7748 section 6.1. PKCS#8 wraps the private key: 302e020100300506032b656e04220420 || key.
        var alicePrivate = Hex("302e020100300506032b656e04220420" + "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        var bobPublic = Hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");

        using var privateKey = await Subtle.ImportKeyAsync(KeyFormat.Pkcs8, alicePrivate, NamedAlgorithm.X25519, false, KeyUsages.DeriveBits);
        using var publicKey = await Subtle.ImportKeyAsync(KeyFormat.Raw, bobPublic, NamedAlgorithm.X25519, true, KeyUsages.None);

        var shared = await Subtle.DeriveBitsAsync(EcdhKeyDeriveParams.X25519(publicKey), privateKey, 256);
        Check.Hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", shared);
    }

    private async Task X25519Generate()
    {
        using var alice = await Subtle.GenerateKeyAsync(NamedAlgorithm.X25519, false, KeyUsages.DeriveBits);
        using var bob = await Subtle.GenerateKeyAsync(NamedAlgorithm.X25519, false, KeyUsages.DeriveBits);
        var a = await Subtle.DeriveBitsAsync(EcdhKeyDeriveParams.X25519(bob.PublicKey), alice.PrivateKey, null);
        var b = await Subtle.DeriveBitsAsync(EcdhKeyDeriveParams.X25519(alice.PublicKey), bob.PrivateKey, null);
        Check.Equal(32, a.Length, "shared secret length");
        Check.Bytes(a, b, "shared secrets");
    }

    private async Task HkdfKnownAnswer()
    {
        // RFC 5869 appendix A.1.
        var ikm = Hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        var salt = Hex("000102030405060708090a0b0c");
        var info = Hex("f0f1f2f3f4f5f6f7f8f9");

        using var key = await Subtle.ImportKeyAsync(KeyFormat.Raw, ikm, NamedAlgorithm.Hkdf, false, KeyUsages.DeriveBits);
        Check.Equal(false, key.Extractable);
        var okm = await Subtle.DeriveBitsAsync(new HkdfParams(DigestAlgorithm.Sha256, salt, info), key, 42 * 8);
        Check.Hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", okm);
    }

    private async Task Pbkdf2KnownAnswer()
    {
        // RFC 6070, iterations 1 and 2.
        using var key = await Subtle.ImportKeyAsync(KeyFormat.Raw, Utf8("password"), NamedAlgorithm.Pbkdf2, false, KeyUsages.DeriveBits);
        Check.Hex("0c60c80f961f0e71f3a9b524af6012062fe037a6", await Subtle.DeriveBitsAsync(new Pbkdf2Params(DigestAlgorithm.Sha1, Utf8("salt"), 1), key, 160));
        Check.Hex("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957", await Subtle.DeriveBitsAsync(new Pbkdf2Params(DigestAlgorithm.Sha1, Utf8("salt"), 2), key, 160));
    }

    private async Task Pbkdf2DeriveKey()
    {
        using var password = await Subtle.ImportKeyAsync(KeyFormat.Raw, Utf8("correct horse battery staple"), NamedAlgorithm.Pbkdf2, false, KeyUsages.DeriveKey);
        var salt = new byte[16];
        crypto.GetRandomValues(salt);
        var pbkdf2 = new Pbkdf2Params(DigestAlgorithm.Sha256, salt, 10_000);

        using var key1 = await Subtle.DeriveKeyAsync(pbkdf2, password, AesKeyGenParams.AesGcm(256), true, KeyUsages.Encrypt | KeyUsages.Decrypt);
        using var key2 = await Subtle.DeriveKeyAsync(pbkdf2, password, AesKeyGenParams.AesGcm(256), true, KeyUsages.Encrypt | KeyUsages.Decrypt);
        Check.True(key1.Algorithm is AesKeyAlgorithm { Length: 256 }, "Derived key is not a 256-bit AES key.");
        Check.Bytes(await Subtle.ExportKeyAsync(KeyFormat.Raw, key1), await Subtle.ExportKeyAsync(KeyFormat.Raw, key2), "derived keys");

        // HMAC as the derived key type.
        using var hmacKey = await Subtle.DeriveKeyAsync(pbkdf2, password, new HmacImportParams(DigestAlgorithm.Sha256) { Length = 256 }, false, KeyUsages.Sign);
        Check.True(hmacKey.Algorithm is HmacKeyAlgorithm { Length: 256 }, $"Unexpected algorithm {hmacKey.Algorithm}.");
    }

    private async Task AesKwKnownAnswer()
    {
        // RFC 3394 section 4.1: wrap 128 bits of key data with a 128-bit KEK.
        using var kek = await Subtle.ImportKeyAsync(KeyFormat.Raw, Hex("000102030405060708090A0B0C0D0E0F"), NamedAlgorithm.AesKw, false, KeyUsages.WrapKey | KeyUsages.UnwrapKey);
        using var keyData = await Subtle.ImportKeyAsync(KeyFormat.Raw, Hex("00112233445566778899AABBCCDDEEFF"), NamedAlgorithm.AesCbc, true, KeyUsages.Encrypt);

        var wrapped = await Subtle.WrapKeyAsync(KeyFormat.Raw, keyData, kek, NamedAlgorithm.AesKw);
        Check.Hex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5", wrapped);

        using var unwrapped = await Subtle.UnwrapKeyAsync(KeyFormat.Raw, wrapped, kek, NamedAlgorithm.AesKw, NamedAlgorithm.AesCbc, true, KeyUsages.Encrypt | KeyUsages.Decrypt);
        Check.Hex("00112233445566778899AABBCCDDEEFF", await Subtle.ExportKeyAsync(KeyFormat.Raw, unwrapped));
        Check.Equal(KeyUsages.Encrypt | KeyUsages.Decrypt, unwrapped.Usages);
    }

    private async Task WrapJwkWithAesGcm()
    {
        using var wrappingKey = await Subtle.GenerateKeyAsync(AesKeyGenParams.AesGcm(256), false, KeyUsages.WrapKey | KeyUsages.UnwrapKey);
        using var signingPair = await Subtle.GenerateKeyAsync(EcKeyGenParams.Ecdsa(NamedCurve.P256), true, KeyUsages.Sign | KeyUsages.Verify);
        var iv = new byte[12];
        crypto.GetRandomValues(iv);

        var wrapped = await Subtle.WrapKeyAsync(KeyFormat.Jwk, signingPair.PrivateKey, wrappingKey, new AesGcmParams(iv));
        using var unwrapped = await Subtle.UnwrapKeyAsync(
            KeyFormat.Jwk, wrapped, wrappingKey, new AesGcmParams(iv), EcKeyImportParams.Ecdsa(NamedCurve.P256), false, KeyUsages.Sign);

        Check.Equal(KeyType.Private, unwrapped.Type);
        Check.Equal(false, unwrapped.Extractable);
        var data = Utf8("wrapped");
        var signature = await Subtle.SignAsync(new EcdsaParams(DigestAlgorithm.Sha256), unwrapped, data);
        Check.True(await Subtle.VerifyAsync(new EcdsaParams(DigestAlgorithm.Sha256), signingPair.PublicKey, signature, data), "Signature from unwrapped key did not verify.");
    }

    private async Task Errors()
    {
        using var key = await Subtle.GenerateKeyAsync(AesKeyGenParams.AesGcm(128), false, KeyUsages.Encrypt);

        // Not extractable.
        await Check.WebCryptoErrorAsync("InvalidAccessError", () => Subtle.ExportKeyAsync(KeyFormat.Raw, key));

        // Usage not allowed.
        await Check.WebCryptoErrorAsync("InvalidAccessError", () => Subtle.DecryptAsync(new AesGcmParams(new byte[12]), key, new byte[32]));

        // Unknown algorithm.
        await Check.WebCryptoErrorAsync("NotSupportedError", () => Subtle.DigestAsync(new DigestAlgorithm("MD5"), new byte[1]));

        // Bad key data: AES keys must be 16, 24 or 32 bytes.
        await Check.WebCryptoErrorAsync("DataError", () => Subtle.ImportKeyAsync(KeyFormat.Raw, new byte[5], NamedAlgorithm.AesGcm, false, KeyUsages.Encrypt));

        // Secret keys must have at least one usage.
        await Check.WebCryptoErrorAsync("SyntaxError", () => Subtle.GenerateKeyAsync(AesKeyGenParams.AesGcm(128), false, KeyUsages.None));

        // The message keeps the browser's text.
        var ex = await Check.ThrowsAsync<WebCryptoException>(() => Subtle.ExportKeyAsync(KeyFormat.Raw, key));
        Check.True(ex.Message.StartsWith("InvalidAccessError", StringComparison.Ordinal), $"Unexpected message '{ex.Message}'.");
        Check.True(ex is System.Security.Cryptography.CryptographicException, "WebCryptoException is not a CryptographicException.");
    }

    private async Task ArgumentValidation()
    {
        using var key = await Subtle.GenerateKeyAsync(AesKeyGenParams.AesGcm(128), true, KeyUsages.Encrypt);
        await Check.ThrowsAsync<ArgumentException>(() => Subtle.ExportKeyAsync(KeyFormat.Jwk, key));
        await Check.ThrowsAsync<ArgumentException>(() => Subtle.ImportKeyAsync(KeyFormat.Jwk, new byte[16], NamedAlgorithm.AesGcm, true, KeyUsages.Encrypt));
        await Check.ThrowsAsync<ArgumentNullException>(() => Subtle.EncryptAsync(null!, key, new byte[1]));
        await Check.ThrowsAsync<ArgumentException>(() => Subtle.DigestAsync(default, new byte[1]));
        await Check.ThrowsAsync<ArgumentException>(() => Subtle.SignAsync(new EcdsaParams(default), key, new byte[1]));
    }

    private async Task DisposedKey()
    {
        var key = await Subtle.GenerateKeyAsync(AesKeyGenParams.AesGcm(128), true, KeyUsages.Encrypt);
        key.Dispose();
        Check.True(key.IsDisposed, "IsDisposed was false.");
        key.Dispose(); // idempotent
        await Check.ThrowsAsync<ObjectDisposedException>(() => Subtle.ExportKeyAsync(KeyFormat.Raw, key));
        await Check.ThrowsAsync<ObjectDisposedException>(() => Subtle.EncryptAsync(new AesGcmParams(new byte[12]), key, new byte[1]));
    }

    private static byte[] Base64UrlDecode(string value) => System.Buffers.Text.Base64Url.DecodeFromChars(value);

    private async Task JSObjectRoundTrip()
    {
        using CryptoKey key = await Subtle.GenerateKeyAsync(AesKeyGenParams.AesGcm(256), false, KeyUsages.Encrypt | KeyUsages.Decrypt);
        System.Runtime.InteropServices.JavaScript.JSObject handle = key.ToJSObject();

        // Wrap the same JavaScript key again, as a store that loaded it from IndexedDB would. Not disposed here,
        // because it shares the handle with `key`.
        CryptoKey wrapped = CryptoKey.FromJSObject(handle);
        Check.Equal(KeyType.Secret, wrapped.Type);
        Check.Equal("AES-GCM", wrapped.Algorithm.Name);
        Check.Equal(256, ((AesKeyAlgorithm)wrapped.Algorithm).Length);
        Check.True(!wrapped.Extractable, "extractable");
        Check.Equal(KeyUsages.Encrypt | KeyUsages.Decrypt, wrapped.Usages);

        byte[] iv = new byte[12];
        byte[] ciphertext = await Subtle.EncryptAsync(new AesGcmParams(iv), wrapped, Utf8("same key"));
        Check.Equal("same key", Encoding.UTF8.GetString(await Subtle.DecryptAsync(new AesGcmParams(iv), key, ciphertext)));

        // Any other object is refused, and not disposed.
        var window = System.Runtime.InteropServices.JavaScript.JSHost.GlobalThis;
        Check.Throws<ArgumentException>(() => CryptoKey.FromJSObject(window));
        Check.True(!window.IsDisposed, "The refused object should not be disposed.");

        CryptoKey disposed = await Subtle.GenerateKeyAsync(AesKeyGenParams.AesGcm(128), true, KeyUsages.Encrypt);
        disposed.Dispose();
        Check.Throws<ObjectDisposedException>(() => disposed.ToJSObject());
    }
}
