namespace BlazorCrypto.Messaging.Tests;

public class CipherSuiteTests
{
    [Fact]
    public void FromId_ReturnsKnownSuites()
    {
        Assert.Same(CipherSuite.X25519Ed25519, CipherSuite.FromId(0x01));
        Assert.Same(CipherSuite.P256, CipherSuite.FromId(0x02));
        Assert.Equal([CipherSuite.X25519Ed25519, CipherSuite.P256], CipherSuite.All);
    }

    [Theory]
    [InlineData(0x00)]
    [InlineData(0x03)]
    [InlineData(0xff)]
    public void FromId_RejectsUnknownIds(byte id) =>
        Assert.Throws<UnsupportedSuiteException>(() => CipherSuite.FromId(id));

    [Fact]
    public void Suites_HaveTheirKeySizes()
    {
        Assert.Equal((1, "X25519Ed25519", 32, 32, 64), Describe(CipherSuite.X25519Ed25519));
        Assert.Equal((2, "P256", 65, 65, 64), Describe(CipherSuite.P256));
        Assert.Equal("P256", CipherSuite.P256.ToString());

        static (int, string, int, int, int) Describe(CipherSuite s) => (s.Id, s.Name, s.SigningKeyLength, s.AgreementKeyLength, s.SignatureLength);
    }

    [Fact]
    public async Task IsSupportedAsync_ChecksItsArgument() =>
        await Assert.ThrowsAsync<ArgumentNullException>(() => CipherSuite.X25519Ed25519.IsSupportedAsync(null!));

    [Fact]
    public void Suites_HaveTheirAlgorithms()
    {
        Assert.Equal("Ed25519", ((Algorithm)CipherSuite.X25519Ed25519.SignAlgorithm).Name);
        Assert.Equal("X25519", ((Algorithm)CipherSuite.X25519Ed25519.AgreementKeyGen).Name);
        var ecdsa = Assert.IsType<EcdsaParams>(CipherSuite.P256.SignAlgorithm);
        Assert.Equal(DigestAlgorithm.Sha256, ecdsa.Hash);
        Assert.Equal(NamedCurve.P256, Assert.IsType<EcKeyGenParams>(CipherSuite.P256.SigningKeyGen).NamedCurve);
        Assert.Equal("ECDH", Assert.IsType<EcKeyImportParams>(CipherSuite.P256.AgreementKeyImport).Name);
        Assert.All(CipherSuite.All, s => Assert.Equal(256, s.SharedSecretBits));
    }
}
