using System.Buffers.Binary;
using BlazorCrypto.Messaging.Internal;
using BlazorCrypto.Messaging.Protection;

namespace BlazorCrypto.Messaging.Tests;

public class RotationFormatTests
{
    // SHA-256("BlazorCrypto.Messaging/v1/next-keys" || B), and the fingerprint of A committing to B, computed with Python's hashlib.
    private const string CommitmentToB = "8be0a97a30071800ad7606e99948c2d9a526319de1cb4438fe6d91536bbb4a06";
    private const string RotatableAFingerprint = "70d313a81822b35ecfc69f28036410d77d22dbecbde2ce686054e3eef712fce6";

    /// <summary>A's keys, committing to B's.</summary>
    private static PublicIdentity RotatableA => PublicIdentity.FromBytes(
        [0x02, 0x01, .. TestIdentities.Sequence(0x00, 32), .. TestIdentities.Sequence(0x20, 32), .. Convert.FromHexString(CommitmentToB)]);

    private static WrappedKey Wrapped(int seed) => new(TestIdentities.Sequence(seed, 12), TestIdentities.Sequence(seed + 50, 64));

    [Fact]
    public void RotatableIdentity_EncodingMatchesTheDesign()
    {
        PublicIdentity a = RotatableA;
        Assert.True(a.IsRotatable);
        Assert.False(TestIdentities.A.IsRotatable);
        Assert.True(TestIdentities.A.NextKeyCommitment.IsEmpty);
        Assert.Equal(CommitmentToB, Convert.ToHexStringLower(a.NextKeyCommitment.Span));
        Assert.Equal(CommitmentToB, Convert.ToHexStringLower(PublicIdentity.Commitment(TestIdentities.B)));
        Assert.Equal(98, a.ToBytes().Length);
        Assert.Equal(131, a.ToString().Length);
        Assert.Equal(a, PublicIdentity.Parse(a.ToString()));
        Assert.Equal(TestIdentities.A.SigningKey.ToArray(), a.SigningKey.ToArray());
        Assert.Equal(TestIdentities.A.AgreementKey.ToArray(), a.AgreementKey.ToArray());
    }

    [Fact]
    public void Fingerprint_CoversTheCommitment()
    {
        PublicIdentity a = RotatableA;
        Assert.Equal(RotatableAFingerprint, Convert.ToHexStringLower(a.Fingerprint.Span));
        Assert.NotEqual(TestIdentities.A, a);
        Assert.NotEqual(TestIdentities.AFingerprint, Convert.ToHexStringLower(a.Fingerprint.Span));
        Assert.Equal(TestIdentities.A, a.WithoutCommitment());
        Assert.NotEqual(SafetyNumber.Compute(TestIdentities.A, TestIdentities.B), SafetyNumber.Compute(a, TestIdentities.B));
    }

    [Fact]
    public void CommitsTo_OnlyTheCommittedKeys()
    {
        PublicIdentity a = RotatableA;
        Assert.True(a.CommitsTo(TestIdentities.B));
        Assert.False(a.CommitsTo(TestIdentities.A));
        Assert.False(TestIdentities.A.CommitsTo(TestIdentities.B));

        // B's keys with a commitment of their own are still B's keys.
        PublicIdentity rotatableB = PublicIdentity.FromBytes([0x02, .. TestIdentities.B.ToBytes()[1..], .. new byte[32]]);
        Assert.True(a.CommitsTo(rotatableB));
    }

    [Fact]
    public void BadIdentityEncodingsAreRejected()
    {
        byte[] a = RotatableA.ToBytes();
        Assert.Throws<MessageFormatException>(() => PublicIdentity.FromBytes(a.AsSpan(0, 97)));
        Assert.Throws<MessageFormatException>(() => PublicIdentity.FromBytes([.. a, 0]));
        Assert.Throws<MessageFormatException>(() => PublicIdentity.FromBytes([0x03, .. a[1..]]));
        Assert.Throws<MessageFormatException>(() => PublicIdentity.FromBytes([0x01, .. a[1..]]));
        Assert.Throws<MessageFormatException>(() => PublicIdentity.FromBytes([0x02, .. TestIdentities.A.ToBytes()[1..]]));
    }

    [Fact]
    public void Statement_RoundTripsAndMatchesTheDesign()
    {
        var at = DateTimeOffset.FromUnixTimeMilliseconds(1_766_000_000_000);
        byte[] body = RotationFormat.BuildBody(RotationKind.Rotate, at, RotatableA, TestIdentities.B);
        Assert.Equal(0x01, body[0]);
        Assert.Equal(0x01, body[1]);
        Assert.Equal(1_766_000_000_000, BinaryPrimitives.ReadInt64BigEndian(body.AsSpan(2)));
        Assert.Equal([0, 98], body[10..12]);
        Assert.Equal(RotatableA.ToBytes(), body[12..110]);
        Assert.Equal([0, 66], body[110..112]);
        Assert.Equal(TestIdentities.B.ToBytes(), body[112..]);
        Assert.Equal([.. "BlazorCrypto.Messaging/v1/rotation"u8, .. body], RotationFormat.SignedData(body));

        byte[] statement = [.. body, .. TestIdentities.Sequence(1, 64), .. TestIdentities.Sequence(100, 64)];
        RotationFormat.Parsed parsed = RotationFormat.Parse(statement);
        Assert.Equal(RotationKind.Rotate, parsed.Kind);
        Assert.Equal(at, parsed.IssuedAt);
        Assert.Equal(RotatableA, parsed.Identity);
        Assert.Equal(TestIdentities.B, parsed.Successor);
        Assert.Equal(body, parsed.Body);
        Assert.Equal(TestIdentities.Sequence(1, 64), parsed.IdentitySignature);
        Assert.Equal(TestIdentities.Sequence(100, 64), parsed.SuccessorSignature);

        // A revocation of an identity that can't rotate has no successor and one signature.
        byte[] revoke = [.. RotationFormat.BuildBody(RotationKind.Revoke, at, TestIdentities.A, null), .. new byte[64]];
        RotationFormat.Parsed revoked = RotationFormat.Parse(revoke);
        Assert.Equal(RotationKind.Revoke, revoked.Kind);
        Assert.Null(revoked.Successor);
        Assert.Null(revoked.SuccessorSignature);
        Assert.Equal(12 + 66 + 2 + 64, revoke.Length);
    }

    [Fact]
    public void BadStatementsAreRejected()
    {
        var at = DateTimeOffset.FromUnixTimeMilliseconds(1);
        byte[] statement = [.. RotationFormat.BuildBody(RotationKind.Rotate, at, RotatableA, TestIdentities.B), .. new byte[128]];
        Assert.Equal(RotationKind.Rotate, RotationFormat.Parse(statement).Kind);

        for (int length = 0; length < statement.Length; length++)
        {
            Assert.ThrowsAny<SecureMessagingException>(() => RotationFormat.Parse(statement.AsSpan(0, length)));
        }

        Assert.Throws<MessageFormatException>(() => RotationFormat.Parse([.. statement, 0]));
        Assert.Throws<MessageFormatException>(() => RotationFormat.Parse(With(statement, 0, 0x02)));
        Assert.Throws<MessageFormatException>(() => RotationFormat.Parse(With(statement, 1, 0x00)));
        Assert.Throws<MessageFormatException>(() => RotationFormat.Parse(With(statement, 1, 0x03)));
        Assert.Throws<MessageFormatException>(() => RotationFormat.Parse(With(statement, 2, 0x7f)));
        Assert.Throws<UnsupportedSuiteException>(() => RotationFormat.Parse(With(statement, 13, 0x09)));
        Assert.Throws<MessageFormatException>(() => RotationFormat.Parse(new byte[RotationFormat.MaxLength + 1]));
    }

    [Fact]
    public void PasswordBlob_HoldsARotatableIdentitysNextKeys()
    {
        var blob = new PasswordProtectedIdentity(
            RotatableA, 600_000, TestIdentities.Sequence(1, 16), Wrapped(100), Wrapped(150), new WrappedNextKeys(TestIdentities.B, Wrapped(10), Wrapped(30)));
        byte[] bytes = blob.ToBytes();
        Assert.Equal([0x01, 0x02, 0x00, 98], bytes[..4]);
        Assert.Equal(RotatableA.ToBytes(), bytes[4..102]);
        Assert.Equal([0, 66], bytes[123..125]);
        Assert.Equal(TestIdentities.B.ToBytes(), bytes[125..191]);
        Assert.Equal(bytes[..191], blob.Header);
        Assert.Equal(Wrapped(100).ToBytes(), bytes[191..269]);
        Assert.Equal(Wrapped(150).ToBytes(), bytes[269..347]);
        Assert.Equal(Wrapped(10).ToBytes(), bytes[347..425]);
        Assert.Equal(Wrapped(30).ToBytes(), bytes[425..]);

        PasswordProtectedIdentity read = PasswordProtectedIdentity.FromBytes(bytes);
        Assert.Equal(TestIdentities.B, read.Next!.PublicKeys);
        Assert.Equal(bytes, read.ToBytes());

        // Next keys that aren't the committed ones, or that carry a commitment, are rejected before anything is unwrapped.
        byte[] otherKeys = [.. bytes[..125], .. TestIdentities.Suite1(0x41, 0x60).ToBytes(), .. bytes[191..]];
        Assert.Throws<MessageFormatException>(() => PasswordProtectedIdentity.FromBytes(otherKeys));
        Assert.Throws<MessageFormatException>(() => PasswordProtectedIdentity.FromBytes(With(bytes, 125, 0x02)));
        Assert.Throws<MessageFormatException>(() => PasswordProtectedIdentity.FromBytes(bytes.AsSpan(0, 425)));

        // Only a rotatable identity's backup has next keys.
        Assert.Throws<MessageFormatException>(() => new PasswordProtectedIdentity(
            TestIdentities.A, 600_000, TestIdentities.Sequence(1, 16), Wrapped(100), Wrapped(150), new WrappedNextKeys(TestIdentities.B, Wrapped(10), Wrapped(30))));
        Assert.Throws<MessageFormatException>(() => new PasswordProtectedIdentity(
            RotatableA, 600_000, TestIdentities.Sequence(1, 16), Wrapped(100), Wrapped(150)));
    }

    private static byte[] With(byte[] data, int index, byte value)
    {
        byte[] copy = (byte[])data.Clone();
        copy[index] = value;
        return copy;
    }
}
