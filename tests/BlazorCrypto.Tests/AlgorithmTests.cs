using BlazorCrypto.Interop;

namespace BlazorCrypto.Tests;

public class AlgorithmTests
{
    private static readonly CryptoKey PublicKey =
        new(null, KeyType.Public, true, new EcKeyAlgorithm(AlgorithmNames.Ecdh, NamedCurve.P256), KeyUsages.None);

    [Fact]
    public void NamedAlgorithm_WritesOnlyName()
    {
        var members = RecordingWriter.Write(NamedAlgorithm.Ed25519);
        Assert.Equal(new Dictionary<string, object> { ["name"] = "Ed25519" }, members);
    }

    [Theory]
    [InlineData("AES-CTR")]
    [InlineData("AES-CBC")]
    [InlineData("AES-GCM")]
    [InlineData("AES-KW")]
    [InlineData("HMAC")]
    [InlineData("HKDF")]
    [InlineData("PBKDF2")]
    [InlineData("RSASSA-PKCS1-v1_5")]
    [InlineData("X25519")]
    public void NamedAlgorithm_WellKnownInstancesHaveSpecNames(string name)
    {
        var all = new[]
        {
            NamedAlgorithm.AesCtr, NamedAlgorithm.AesCbc, NamedAlgorithm.AesGcm, NamedAlgorithm.AesKw, NamedAlgorithm.Hmac,
            NamedAlgorithm.Hkdf, NamedAlgorithm.Pbkdf2, NamedAlgorithm.RsaSsaPkcs1V15, NamedAlgorithm.X25519, NamedAlgorithm.Ed25519,
        };
        Assert.Contains(all, a => a.Name == name);
    }

    [Fact]
    public void AesGcmParams_OmitsUnsetOptionalMembers()
    {
        var members = RecordingWriter.Write(new AesGcmParams(new byte[] { 1, 2, 3 }));
        Assert.Equal(["iv", "name"], members.Keys.Order());
        Assert.Equal("AES-GCM", members["name"]);
        Assert.Equal(new byte[] { 1, 2, 3 }, members["iv"]);
    }

    [Fact]
    public void AesGcmParams_WritesOptionalMembers()
    {
        var members = RecordingWriter.Write(new AesGcmParams(new byte[12]) { AdditionalData = new byte[] { 9 }, TagLength = 96 });
        Assert.Equal(new byte[] { 9 }, members["additionalData"]);
        Assert.Equal(96, members["tagLength"]);
    }

    [Fact]
    public void AesGcmParams_EmptyAdditionalDataIsStillWritten()
    {
        var members = RecordingWriter.Write(new AesGcmParams(new byte[12]) { AdditionalData = ReadOnlyMemory<byte>.Empty });
        Assert.Equal(Array.Empty<byte>(), members["additionalData"]);
    }

    [Fact]
    public void AesCtrAndCbcParams()
    {
        var ctr = RecordingWriter.Write(new AesCtrParams(new byte[16], 64));
        Assert.Equal("AES-CTR", ctr["name"]);
        Assert.Equal(64, ctr["length"]);
        Assert.Equal(16, ((byte[])ctr["counter"]).Length);

        var cbc = RecordingWriter.Write(new AesCbcParams(new byte[16]));
        Assert.Equal("AES-CBC", cbc["name"]);
        Assert.Equal(16, ((byte[])cbc["iv"]).Length);
    }

    [Fact]
    public void AesKeyGenParams_Factories()
    {
        Assert.Equal("AES-CTR", AesKeyGenParams.AesCtr(128).Name);
        Assert.Equal("AES-CBC", AesKeyGenParams.AesCbc(128).Name);
        Assert.Equal("AES-KW", AesKeyGenParams.AesKw(128).Name);
        var members = RecordingWriter.Write(AesKeyGenParams.AesGcm(256));
        Assert.Equal("AES-GCM", members["name"]);
        Assert.Equal(256, members["length"]);
    }

    [Fact]
    public void RsaHashedKeyGenParams_DefaultsTo65537()
    {
        var members = RecordingWriter.Write(RsaHashedKeyGenParams.RsaOaep(2048, DigestAlgorithm.Sha256));
        Assert.Equal("RSA-OAEP", members["name"]);
        Assert.Equal(2048, members["modulusLength"]);
        Assert.Equal(new byte[] { 1, 0, 1 }, members["publicExponent"]);
        Assert.Equal("SHA-256", members["hash"]);
    }

    [Fact]
    public void RsaParams_Names()
    {
        Assert.Equal("RSASSA-PKCS1-v1_5", RsaHashedKeyGenParams.RsaSsaPkcs1V15(2048, DigestAlgorithm.Sha256).Name);
        Assert.Equal("RSA-PSS", RsaHashedKeyGenParams.RsaPss(2048, DigestAlgorithm.Sha256).Name);
        Assert.Equal("RSASSA-PKCS1-v1_5", RsaHashedImportParams.RsaSsaPkcs1V15(DigestAlgorithm.Sha256).Name);
        Assert.Equal("RSA-PSS", RsaHashedImportParams.RsaPss(DigestAlgorithm.Sha256).Name);
        Assert.Equal("RSA-OAEP", RsaHashedImportParams.RsaOaep(DigestAlgorithm.Sha256).Name);

        var import = RecordingWriter.Write(RsaHashedImportParams.RsaPss(DigestAlgorithm.Sha512));
        Assert.Equal("SHA-512", import["hash"]);

        var pss = RecordingWriter.Write(new RsaPssParams(32));
        Assert.Equal(32, pss["saltLength"]);
    }

    [Fact]
    public void RsaOaepParams_Label()
    {
        Assert.False(RecordingWriter.Write(new RsaOaepParams()).ContainsKey("label"));
        Assert.Equal(new byte[] { 7 }, RecordingWriter.Write(new RsaOaepParams { Label = new byte[] { 7 } })["label"]);
    }

    [Fact]
    public void EcParams()
    {
        var gen = RecordingWriter.Write(EcKeyGenParams.Ecdsa(NamedCurve.P384));
        Assert.Equal("ECDSA", gen["name"]);
        Assert.Equal("P-384", gen["namedCurve"]);

        var import = RecordingWriter.Write(EcKeyImportParams.Ecdh(NamedCurve.P521));
        Assert.Equal("ECDH", import["name"]);
        Assert.Equal("P-521", import["namedCurve"]);

        Assert.Equal("SHA-256", RecordingWriter.Write(new EcdsaParams(DigestAlgorithm.Sha256))["hash"]);
    }

    [Fact]
    public void EcdhKeyDeriveParams_WritesPublicKey()
    {
        var ecdh = RecordingWriter.Write(new EcdhKeyDeriveParams(PublicKey));
        Assert.Equal("ECDH", ecdh["name"]);
        Assert.Same(PublicKey, ecdh["public"]);

        Assert.Equal("X25519", EcdhKeyDeriveParams.X25519(PublicKey).Name);
        Assert.Throws<ArgumentNullException>(() => new EcdhKeyDeriveParams(null!));
    }

    [Fact]
    public void HmacParams_OptionalLength()
    {
        var gen = RecordingWriter.Write(new HmacKeyGenParams(DigestAlgorithm.Sha256));
        Assert.Equal(["hash", "name"], gen.Keys.Order());
        Assert.Equal(512, RecordingWriter.Write(new HmacKeyGenParams(DigestAlgorithm.Sha256) { Length = 512 })["length"]);
        Assert.Equal(256, RecordingWriter.Write(new HmacImportParams(DigestAlgorithm.Sha1) { Length = 256 })["length"]);
    }

    [Fact]
    public void KdfParams()
    {
        var hkdf = RecordingWriter.Write(new HkdfParams(DigestAlgorithm.Sha256, new byte[] { 1 }, new byte[] { 2 }));
        Assert.Equal("HKDF", hkdf["name"]);
        Assert.Equal(new byte[] { 1 }, hkdf["salt"]);
        Assert.Equal(new byte[] { 2 }, hkdf["info"]);

        var pbkdf2 = RecordingWriter.Write(new Pbkdf2Params(DigestAlgorithm.Sha512, new byte[] { 3 }, 600_000));
        Assert.Equal("PBKDF2", pbkdf2["name"]);
        Assert.Equal(600_000, pbkdf2["iterations"]);
        Assert.Equal("SHA-512", pbkdf2["hash"]);
    }

    [Fact]
    public void DefaultDigestAlgorithmIsRejectedWhenWritten()
    {
        Assert.Throws<ArgumentException>(() => RecordingWriter.Write(new EcdsaParams(default)));
        Assert.Throws<ArgumentException>(() => RecordingWriter.Write(new EcKeyGenParams(AlgorithmNames.Ecdsa, default)));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public void BlankNamesAreRejected(string name)
    {
        Assert.Throws<ArgumentException>(() => new NamedAlgorithm(name));
        Assert.Throws<ArgumentException>(() => new AesKeyGenParams(name, 128));
        Assert.Throws<ArgumentException>(() => new DigestAlgorithm(name));
        Assert.Throws<ArgumentException>(() => new NamedCurve(name));
    }

    [Fact]
    public void ForeignIAlgorithmImplementationsAreRejected()
    {
        var ex = Assert.Throws<ArgumentException>(() => JSObjectAlgorithmWriter.Create(new ForeignAlgorithm(), "algorithm"));
        Assert.Equal("algorithm", ex.ParamName);
    }

    [Fact]
    public void ToStringIsName() => Assert.Equal("AES-GCM", new AesGcmParams(new byte[12]).ToString());

    private sealed class ForeignAlgorithm : IEncryptAlgorithm
    {
        public string Name => "AES-GCM";
    }
}
