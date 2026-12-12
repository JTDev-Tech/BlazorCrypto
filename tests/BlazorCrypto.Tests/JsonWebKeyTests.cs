using System.Text.Json;

namespace BlazorCrypto.Tests;

public class JsonWebKeyTests
{
    [Fact]
    public void RoundTripsEcKey()
    {
        const string json = """{"kty":"EC","key_ops":["sign"],"ext":true,"crv":"P-256","x":"xx","y":"yy","d":"dd"}""";
        var jwk = JsonWebKey.FromJson(json);
        Assert.Equal("EC", jwk.Kty);
        Assert.Equal(["sign"], jwk.KeyOps!);
        Assert.True(jwk.Ext);
        Assert.Equal("P-256", jwk.Crv);
        Assert.Equal("dd", jwk.D);
        Assert.Equal(json, jwk.ToJson());
    }

    [Fact]
    public void OmitsNullMembers() => Assert.Equal("""{"kty":"oct","k":"AAAA"}""", new JsonWebKey { Kty = "oct", K = "AAAA" }.ToJson());

    [Fact]
    public void KeepsUnknownMembers()
    {
        var jwk = JsonWebKey.FromJson("""{"kty":"oct","kid":"key-1","k":"AA"}""");
        Assert.Equal("key-1", jwk.AdditionalMembers!["kid"].GetString());
        Assert.Contains("\"kid\":\"key-1\"", jwk.ToJson(), StringComparison.Ordinal);
    }

    [Fact]
    public void ReadsRsaMembers()
    {
        var jwk = JsonWebKey.FromJson("""{"kty":"RSA","alg":"PS256","n":"nn","e":"AQAB","p":"p","q":"q","dp":"dp","dq":"dq","qi":"qi","oth":[{"r":"r","d":"d","t":"t"}]}""");
        Assert.Equal("PS256", jwk.Alg);
        Assert.Equal("AQAB", jwk.E);
        Assert.Equal("qi", jwk.Qi);
        var oth = Assert.Single(jwk.Oth!);
        Assert.Equal("t", oth.T);
    }

    [Fact]
    public void InvalidJsonThrows()
    {
        Assert.ThrowsAny<JsonException>(() => JsonWebKey.FromJson("null"));
        Assert.ThrowsAny<JsonException>(() => JsonWebKey.FromJson("{"));
        Assert.Throws<ArgumentNullException>(() => JsonWebKey.FromJson(null!));
    }
}
