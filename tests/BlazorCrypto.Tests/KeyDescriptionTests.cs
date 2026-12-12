using BlazorCrypto.Interop;

namespace BlazorCrypto.Tests;

public class KeyDescriptionTests
{
    private static CryptoKey Parse(string algorithmJson, string type = "secret", bool extractable = true, string usages = "[]") =>
        KeyDescription.Parse(null, $$"""{"type":"{{type}}","extractable":{{(extractable ? "true" : "false")}},"usages":{{usages}},"algorithm":{{algorithmJson}}}""");

    [Fact]
    public void Aes()
    {
        var key = Parse("""{"name":"AES-GCM","length":256}""", usages: """["encrypt","decrypt"]""");
        Assert.Equal(KeyType.Secret, key.Type);
        Assert.True(key.Extractable);
        Assert.Equal(KeyUsages.Encrypt | KeyUsages.Decrypt, key.Usages);
        var aes = Assert.IsType<AesKeyAlgorithm>(key.Algorithm);
        Assert.Equal("AES-GCM", aes.Name);
        Assert.Equal(256, aes.Length);
    }

    [Fact]
    public void Hmac()
    {
        var key = Parse("""{"name":"HMAC","hash":"SHA-384","length":1024}""", extractable: false, usages: """["sign"]""");
        Assert.False(key.Extractable);
        var hmac = Assert.IsType<HmacKeyAlgorithm>(key.Algorithm);
        Assert.Equal(DigestAlgorithm.Sha384, hmac.Hash);
        Assert.Equal(1024, hmac.Length);
    }

    [Fact]
    public void RsaHashed()
    {
        var key = Parse("""{"name":"RSA-PSS","modulusLength":2048,"publicExponent":[1,0,1],"hash":"SHA-256"}""", type: "public", usages: """["verify"]""");
        Assert.Equal(KeyType.Public, key.Type);
        var rsa = Assert.IsType<RsaHashedKeyAlgorithm>(key.Algorithm);
        Assert.Equal(2048, rsa.ModulusLength);
        Assert.Equal(new byte[] { 1, 0, 1 }, rsa.PublicExponent.ToArray());
        Assert.Equal(DigestAlgorithm.Sha256, rsa.Hash);
    }

    [Fact]
    public void RsaWithoutHash()
    {
        var key = Parse("""{"name":"RSA-X","modulusLength":4096,"publicExponent":[3]}""", type: "private");
        var rsa = Assert.IsType<RsaKeyAlgorithm>(key.Algorithm);
        Assert.Equal(4096, rsa.ModulusLength);
        Assert.Equal(KeyType.Private, key.Type);
    }

    [Fact]
    public void Ec()
    {
        var key = Parse("""{"name":"ECDH","namedCurve":"P-521"}""", type: "private", usages: """["deriveKey","deriveBits"]""");
        var ec = Assert.IsType<EcKeyAlgorithm>(key.Algorithm);
        Assert.Equal(NamedCurve.P521, ec.NamedCurve);
        Assert.Equal(KeyUsages.DeriveKey | KeyUsages.DeriveBits, key.Usages);
    }

    [Fact]
    public void NameOnly()
    {
        var key = Parse("""{"name":"Ed25519"}""", type: "public");
        Assert.Equal(typeof(KeyAlgorithm), key.Algorithm.GetType());
        Assert.Equal("Ed25519", key.Algorithm.Name);
    }

    [Fact]
    public void UnknownUsagesAreIgnored()
    {
        var key = Parse("""{"name":"X"}""", usages: """["sign","future-usage"]""");
        Assert.Equal(KeyUsages.Sign, key.Usages);
    }

    [Fact]
    public void UnknownTypeThrows() =>
        Assert.Throws<WebCryptoException>(() => Parse("""{"name":"X"}""", type: "weird"));

    [Fact]
    public void KeyWithoutHandleIsDisposedAndThrows()
    {
        var key = Parse("""{"name":"AES-GCM","length":128}""");
        Assert.True(key.IsDisposed);
        Assert.Throws<ObjectDisposedException>(() => key.Handle);
        key.Dispose();
    }

    [Fact]
    public void ToStringDescribesKey()
    {
        var key = Parse("""{"name":"AES-GCM","length":128}""", usages: """["encrypt"]""");
        Assert.Equal("CryptoKey { type: Secret, algorithm: AES-GCM, usages: Encrypt }", key.ToString());
    }
}
