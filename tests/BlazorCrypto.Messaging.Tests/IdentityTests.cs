namespace BlazorCrypto.Messaging.Tests;

public class IdentityTests
{
    [Fact]
    public void FromBytes_ExposesKeysAndFingerprint()
    {
        PublicIdentity a = TestIdentities.A;
        Assert.Same(CipherSuite.X25519Ed25519, a.Suite);
        Assert.Equal(TestIdentities.Sequence(0, 32), a.SigningKey.ToArray());
        Assert.Equal(TestIdentities.Sequence(32, 32), a.AgreementKey.ToArray());
        Assert.Equal(TestIdentities.AFingerprint, Convert.ToHexStringLower(a.Fingerprint.Span));
        Assert.Equal(TestIdentities.BFingerprint, Convert.ToHexStringLower(TestIdentities.B.Fingerprint.Span));
    }

    [Fact]
    public void Encoding_RoundTrips()
    {
        PublicIdentity a = TestIdentities.A;
        byte[] bytes = a.ToBytes();
        Assert.Equal(66, bytes.Length);
        Assert.Equal([0x01, 0x01], bytes[..2]);
        Assert.Equal(TestIdentities.AText, a.ToString());
        Assert.Equal(88, a.ToString().Length);
        Assert.Equal(a, PublicIdentity.Parse(TestIdentities.AText));
        Assert.Equal(a, PublicIdentity.FromBytes(bytes));
    }

    [Fact]
    public void ToBytes_ReturnsACopy()
    {
        PublicIdentity a = TestIdentities.A;
        a.ToBytes()[2] ^= 0xff;
        Assert.Equal(TestIdentities.AText, a.ToString());
    }

    [Fact]
    public void Equality_IsByEncoding()
    {
        Assert.Equal(TestIdentities.A, TestIdentities.A);
        Assert.Equal(TestIdentities.A.GetHashCode(), TestIdentities.A.GetHashCode());
        Assert.NotEqual(TestIdentities.A, TestIdentities.B);
        Assert.False(TestIdentities.A.Equals(null));
        Assert.False(TestIdentities.A.Equals((object)"x"));
    }

    [Fact]
    public void FromBytes_RejectsBadVersion() =>
        Assert.Throws<MessageFormatException>(() => PublicIdentity.FromBytes([0x02, .. TestIdentities.A.ToBytes()[1..]]));

    [Fact]
    public void FromBytes_RejectsUnknownSuite() =>
        Assert.Throws<UnsupportedSuiteException>(() => PublicIdentity.FromBytes([0x01, 0x7f, .. TestIdentities.A.ToBytes()[2..]]));

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(65)]
    [InlineData(67)]
    public void FromBytes_RejectsWrongLength(int length)
    {
        byte[] data = [.. TestIdentities.A.ToBytes(), 0];
        Assert.Throws<MessageFormatException>(() => PublicIdentity.FromBytes(data.AsSpan(0, length)));
    }

    [Fact]
    public void P256Identity_HasItsOwnLength()
    {
        PublicIdentity p = TestIdentities.P256();
        Assert.Same(CipherSuite.P256, p.Suite);
        Assert.Equal(65, p.SigningKey.Length);
        Assert.Equal(65, p.AgreementKey.Length);
        Assert.Equal(132, p.ToBytes().Length);
    }

    [Fact]
    public void Parse_RejectsInvalidText()
    {
        Assert.Throws<ArgumentNullException>(() => PublicIdentity.Parse(null!));
        Assert.Throws<MessageFormatException>(() => PublicIdentity.Parse("not base64url!"));
        Assert.Throws<MessageFormatException>(() => PublicIdentity.Parse("AQE"));
    }

    [Fact]
    public void TryParse_ReturnsFalseForInvalidText()
    {
        Assert.True(PublicIdentity.TryParse(TestIdentities.AText, out PublicIdentity? parsed));
        Assert.Equal(TestIdentities.A, parsed);
        Assert.False(PublicIdentity.TryParse(null, out parsed));
        Assert.Null(parsed);
        Assert.False(PublicIdentity.TryParse("not base64url!", out _));
        Assert.False(PublicIdentity.TryParse("AX8", out _)); // unknown suite
    }

    [Fact]
    public void SafetyNumber_MatchesVectorInBothOrders()
    {
        Assert.Equal(TestIdentities.SafetyNumberAB, SafetyNumber.Compute(TestIdentities.A, TestIdentities.B));
        Assert.Equal(TestIdentities.SafetyNumberAB, SafetyNumber.Compute(TestIdentities.B, TestIdentities.A));
    }

    [Fact]
    public void SafetyNumber_HasTwelveGroupsOfFiveDigits()
    {
        string[] groups = SafetyNumber.Compute(TestIdentities.A, TestIdentities.Suite1(1, 2)).Split(' ');
        Assert.Equal(12, groups.Length);
        Assert.All(groups, g => Assert.Matches("^[0-9]{5}$", g));
    }

    [Fact]
    public void SafetyNumber_RejectsDifferentSuites()
    {
        Assert.Throws<UnsupportedSuiteException>(() => SafetyNumber.Compute(TestIdentities.A, TestIdentities.P256()));
        Assert.Throws<ArgumentNullException>(() => SafetyNumber.Compute(null!, TestIdentities.A));
    }
}
