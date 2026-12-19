namespace BlazorCrypto.Messaging;

/// <summary>
/// A number two parties compare out of band (in person, over the phone) to confirm that each has the other's
/// real public identity. Both parties get the same number.
/// </summary>
public static class SafetyNumber
{
    /// <summary>Computes the safety number for two identities: 60 digits in 12 groups of 5, separated by spaces.</summary>
    /// <exception cref="UnsupportedSuiteException">The identities use different suites.</exception>
    public static string Compute(PublicIdentity first, PublicIdentity second) => throw new NotImplementedException();
}
