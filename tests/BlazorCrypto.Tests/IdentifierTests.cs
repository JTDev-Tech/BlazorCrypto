namespace BlazorCrypto.Tests;

public class IdentifierTests
{
    [Fact]
    public void DigestAlgorithm_WellKnownNames()
    {
        Assert.Equal("SHA-1", DigestAlgorithm.Sha1.Name);
        Assert.Equal("SHA-256", DigestAlgorithm.Sha256.Name);
        Assert.Equal("SHA-384", DigestAlgorithm.Sha384.Name);
        Assert.Equal("SHA-512", DigestAlgorithm.Sha512.Name);
    }

    [Fact]
    public void DigestAlgorithm_EqualityIgnoresCase()
    {
        Assert.Equal(DigestAlgorithm.Sha256, new DigestAlgorithm("sha-256"));
        Assert.True(DigestAlgorithm.Sha256 == new DigestAlgorithm("Sha-256"));
        Assert.Equal(DigestAlgorithm.Sha256.GetHashCode(), new DigestAlgorithm("sha-256").GetHashCode());
        Assert.True(DigestAlgorithm.Sha256 != DigestAlgorithm.Sha512);
        Assert.False(DigestAlgorithm.Sha256.Equals((object)"SHA-256"));
    }

    [Fact]
    public void DigestAlgorithm_Default()
    {
        DigestAlgorithm value = default;
        Assert.Null(value.Name);
        Assert.Equal(string.Empty, value.ToString());
        Assert.Equal(0, value.GetHashCode());
        Assert.Equal(default, value);
    }

    [Fact]
    public void NamedCurve_WellKnownNamesAndEquality()
    {
        Assert.Equal("P-256", NamedCurve.P256.Name);
        Assert.Equal("P-384", NamedCurve.P384.ToString());
        Assert.Equal("P-521", NamedCurve.P521.Name);
        Assert.Equal(NamedCurve.P256, new NamedCurve("P-256"));
        Assert.True(NamedCurve.P256 != NamedCurve.P384);
    }

    [Fact]
    public void AlgorithmNames_MatchTheSpecification()
    {
        Assert.Equal("RSASSA-PKCS1-v1_5", AlgorithmNames.RsaSsaPkcs1V15);
        Assert.Equal("RSA-PSS", AlgorithmNames.RsaPss);
        Assert.Equal("RSA-OAEP", AlgorithmNames.RsaOaep);
        Assert.Equal("ECDSA", AlgorithmNames.Ecdsa);
        Assert.Equal("ECDH", AlgorithmNames.Ecdh);
        Assert.Equal("Ed25519", AlgorithmNames.Ed25519);
        Assert.Equal("X25519", AlgorithmNames.X25519);
        Assert.Equal("AES-KW", AlgorithmNames.AesKw);
        Assert.Equal("PBKDF2", AlgorithmNames.Pbkdf2);
    }
}
