namespace BlazorCrypto.Messaging.Tests;

/// <summary>Fixed public identities whose fingerprints and safety number were computed independently (Python, hashlib).</summary>
internal static class TestIdentities
{
    /// <summary>Signing key 00..1f, agreement key 20..3f.</summary>
    public static PublicIdentity A => Suite1(0x00, 0x20);

    /// <summary>Signing key 40..5f, agreement key 60..7f.</summary>
    public static PublicIdentity B => Suite1(0x40, 0x60);

    public const string AText = "AQEAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_";

    public const string AFingerprint = "e854e813d7990378201cf383ee8e6cc3d58ac76e707eef5bf33367e74eb91cd1";

    public const string BFingerprint = "800e792d748744d65d75bfab3479c27e56345433cb792d786d16c433a4522b25";

    public const string SafetyNumberAB = "91714 95902 82772 05760 22014 76209 20743 34685 21459 07859 73059 74286";

    public static byte[] Sequence(int start, int count) => [.. Enumerable.Range(start, count).Select(i => (byte)i)];

    public static PublicIdentity Suite1(int signingStart, int agreementStart) =>
        PublicIdentity.FromBytes([0x01, 0x01, .. Sequence(signingStart, 32), .. Sequence(agreementStart, 32)]);

    public static PublicIdentity P256() =>
        PublicIdentity.FromBytes([0x01, 0x02, 0x04, .. Sequence(1, 64), 0x04, .. Sequence(65, 64)]);
}
