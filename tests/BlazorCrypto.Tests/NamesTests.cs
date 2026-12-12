using BlazorCrypto.Interop;

namespace BlazorCrypto.Tests;

public class NamesTests
{
    [Fact]
    public void ToNames_None() => Assert.Empty(Names.ToNames(KeyUsages.None));

    [Fact]
    public void ToNames_AllInSpecOrder()
    {
        var all = KeyUsages.Encrypt | KeyUsages.Decrypt | KeyUsages.Sign | KeyUsages.Verify
            | KeyUsages.DeriveKey | KeyUsages.DeriveBits | KeyUsages.WrapKey | KeyUsages.UnwrapKey;
        Assert.Equal(
            ["encrypt", "decrypt", "sign", "verify", "deriveKey", "deriveBits", "wrapKey", "unwrapKey"],
            Names.ToNames(all));
    }

    [Fact]
    public void ToNames_UnknownFlagsThrow() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => Names.ToNames((KeyUsages)0x100));

    [Theory]
    [InlineData("encrypt", KeyUsages.Encrypt)]
    [InlineData("deriveBits", KeyUsages.DeriveBits)]
    [InlineData("unwrapKey", KeyUsages.UnwrapKey)]
    [InlineData("Encrypt", KeyUsages.None)]
    [InlineData("something-new", KeyUsages.None)]
    public void ParseUsage(string name, KeyUsages expected) => Assert.Equal(expected, Names.ParseUsage(name));

    [Theory]
    [InlineData(KeyFormat.Raw, "raw")]
    [InlineData(KeyFormat.Pkcs8, "pkcs8")]
    [InlineData(KeyFormat.Spki, "spki")]
    [InlineData(KeyFormat.Jwk, "jwk")]
    public void ToName(KeyFormat format, string expected) => Assert.Equal(expected, Names.ToName(format));

    [Fact]
    public void ToName_UnknownFormatThrows() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => Names.ToName((KeyFormat)42));

    [Fact]
    public void ToBinaryFormatName_RejectsJwk()
    {
        var ex = Assert.Throws<ArgumentException>(() => Names.ToBinaryFormatName(KeyFormat.Jwk, "format"));
        Assert.Equal("format", ex.ParamName);
        Assert.Equal("spki", Names.ToBinaryFormatName(KeyFormat.Spki, "format"));
    }
}
