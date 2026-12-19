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
    public void P256_IsNotImplementedYet()
    {
        Assert.Throws<UnsupportedSuiteException>(CipherSuite.P256.EnsureImplemented);
        CipherSuite.X25519Ed25519.EnsureImplemented();
    }

    [Fact]
    public async Task IsSupportedAsync_IsFalseForUnimplementedSuites()
    {
        Assert.False(await CipherSuite.P256.IsSupportedAsync(Crypto.Default.Subtle));
        await Assert.ThrowsAsync<ArgumentNullException>(() => CipherSuite.X25519Ed25519.IsSupportedAsync(null!));
    }
}
