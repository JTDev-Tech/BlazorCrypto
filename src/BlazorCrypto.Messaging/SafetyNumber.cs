using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using BlazorCrypto.Messaging.Internal;

namespace BlazorCrypto.Messaging;

/// <summary>
/// A number two parties compare out of band (in person, over the phone) to confirm that each has the other's
/// real public identity. Both parties get the same number.
/// </summary>
public static class SafetyNumber
{
    private const int Groups = 12;
    private const int BytesPerGroup = 5;

    /// <summary>Computes the safety number for two identities: 60 digits in 12 groups of 5, separated by spaces.</summary>
    /// <exception cref="UnsupportedSuiteException">The identities use different suites.</exception>
    public static string Compute(PublicIdentity first, PublicIdentity second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        if (!first.Suite.Equals(second.Suite))
        {
            throw new UnsupportedSuiteException($"The identities use different cipher suites ({first.Suite.Name} and {second.Suite.Name}).");
        }

        ReadOnlyMemory<byte> a = first.Fingerprint;
        ReadOnlyMemory<byte> b = second.Fingerprint;
        if (a.Span.SequenceCompareTo(b.Span) > 0)
        {
            (a, b) = (b, a);
        }

        byte[] hash = SHA512.HashData([.. MessageFormat.SafetyNumberLabel, .. a.Span, .. b.Span]);
        var text = new StringBuilder((Groups * 6) - 1);
        for (int group = 0; group < Groups; group++)
        {
            ulong value = 0;
            for (int i = 0; i < BytesPerGroup; i++)
            {
                value = (value << 8) | hash[(group * BytesPerGroup) + i];
            }

            if (group > 0)
            {
                text.Append(' ');
            }

            text.Append((value % 100_000).ToString("D5", CultureInfo.InvariantCulture));
        }

        return text.ToString();
    }
}
