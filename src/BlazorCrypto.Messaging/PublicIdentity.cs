using System.Buffers.Binary;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using BlazorCrypto.Messaging.Internal;

namespace BlazorCrypto.Messaging;

/// <summary>
/// The public half of an identity: its suite, its signing and agreement public keys and, for an identity that can be
/// rotated, a commitment to its next keys. Plain data that can be shared, stored and compared. See section 4 of
/// docs/messaging-design.md.
/// </summary>
public sealed class PublicIdentity : IEquatable<PublicIdentity>
{
    private readonly byte[] encoding;
    private readonly byte[] fingerprint;

    // Browser keys imported from the raw public keys on first use.
    private CryptoKey? verifyKey;
    private CryptoKey? agreementPublicKey;

    /// <summary>The encoding version of an identity that can't be rotated.</summary>
    internal const byte FixedVersion = 0x01;

    /// <summary>The encoding version of an identity that commits to its next keys and so can be rotated (section 4.1).</summary>
    internal const byte RotatableVersion = 0x02;

    /// <summary>The length of the commitment to the next keys.</summary>
    internal const int CommitmentLength = 32;

    internal PublicIdentity(CipherSuite suite, ReadOnlySpan<byte> signingKey, ReadOnlySpan<byte> agreementKey)
        : this(suite, signingKey, agreementKey, [])
    {
    }

    /// <param name="suite">The suite.</param>
    /// <param name="signingKey">The raw signing public key.</param>
    /// <param name="agreementKey">The raw agreement public key.</param>
    /// <param name="nextKeyCommitment">Empty for an identity that can't be rotated, else the 32-byte commitment.</param>
    internal PublicIdentity(CipherSuite suite, ReadOnlySpan<byte> signingKey, ReadOnlySpan<byte> agreementKey, ReadOnlySpan<byte> nextKeyCommitment)
    {
        if (signingKey.Length != suite.SigningKeyLength || agreementKey.Length != suite.AgreementKeyLength)
        {
            throw new MessageFormatException($"The public keys have the wrong length for suite {suite.Name}.");
        }

        if (nextKeyCommitment.Length is not (0 or CommitmentLength))
        {
            throw new MessageFormatException($"A next-key commitment is {CommitmentLength} bytes, not {nextKeyCommitment.Length}.");
        }

        Suite = suite;
        byte version = nextKeyCommitment.IsEmpty ? FixedVersion : RotatableVersion;
        encoding = [version, suite.Id, .. signingKey, .. agreementKey, .. nextKeyCommitment];
        fingerprint = SHA256.HashData([.. MessageFormat.FingerprintLabel, .. encoding]);
    }

    /// <summary>The identity's cipher suite.</summary>
    public CipherSuite Suite { get; }

    /// <summary>The raw signing public key (Ed25519, or uncompressed P-256).</summary>
    public ReadOnlyMemory<byte> SigningKey => encoding.AsMemory(2, Suite.SigningKeyLength);

    /// <summary>The raw agreement public key (X25519, or uncompressed P-256).</summary>
    public ReadOnlyMemory<byte> AgreementKey => encoding.AsMemory(2 + Suite.SigningKeyLength, Suite.AgreementKeyLength);

    /// <summary>The 32-byte fingerprint that names this identity inside messages.</summary>
    public ReadOnlyMemory<byte> Fingerprint => fingerprint;

    /// <summary>
    /// Whether the identity was created rotatable: it commits to its next keys, so its owner can rotate to them with a
    /// statement contacts can verify (section 4.1). Fixed when the identity is created; the fingerprint covers it.
    /// </summary>
    public bool IsRotatable => encoding[0] == RotatableVersion;

    /// <summary>
    /// The commitment to the next keys, <c>SHA-256("BlazorCrypto.Messaging/v1/next-keys" || next keys)</c>, or empty
    /// if the identity can't be rotated.
    /// </summary>
    public ReadOnlyMemory<byte> NextKeyCommitment => IsRotatable ? encoding.AsMemory(encoding.Length - CommitmentLength) : ReadOnlyMemory<byte>.Empty;

    /// <summary>The same keys as an identity that can't be rotated: how the next keys are written and committed to.</summary>
    internal PublicIdentity WithoutCommitment() => IsRotatable ? new PublicIdentity(Suite, SigningKey.Span, AgreementKey.Span) : this;

    /// <summary>Whether <paramref name="next"/> has the keys this identity committed to.</summary>
    internal bool CommitsTo(PublicIdentity next) =>
        IsRotatable && next.Suite.Equals(Suite) && CryptographicOperations.FixedTimeEquals(NextKeyCommitment.Span, Commitment(next));

    /// <summary>The commitment to <paramref name="next"/>'s keys (its commitment, if any, is left out).</summary>
    internal static byte[] Commitment(PublicIdentity next) =>
        SHA256.HashData([.. MessageFormat.NextKeysLabel, .. next.WithoutCommitment().encoding]);

    /// <summary>Decodes an identity from <see cref="ToBytes"/> output.</summary>
    /// <exception cref="MessageFormatException">The data is not a valid public identity.</exception>
    /// <exception cref="UnsupportedSuiteException">The suite is unknown.</exception>
    public static PublicIdentity FromBytes(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            throw new MessageFormatException("The public identity is too short.");
        }

        if (data[0] is not (FixedVersion or RotatableVersion))
        {
            throw new MessageFormatException($"Unknown public identity version 0x{data[0]:x2}.");
        }

        CipherSuite suite = CipherSuite.FromId(data[1]);
        int keysEnd = 2 + suite.SigningKeyLength + suite.AgreementKeyLength;
        int length = keysEnd + (data[0] == RotatableVersion ? CommitmentLength : 0);
        if (data.Length != length)
        {
            throw new MessageFormatException($"This public identity of suite {suite.Name} is {length} bytes, not {data.Length}.");
        }

        return new PublicIdentity(
            suite, data.Slice(2, suite.SigningKeyLength), data.Slice(2 + suite.SigningKeyLength, suite.AgreementKeyLength), data[keysEnd..]);
    }

    /// <summary>Decodes an identity from <see cref="ToString"/> output (base64url).</summary>
    /// <exception cref="MessageFormatException">The text is not a valid public identity.</exception>
    /// <exception cref="UnsupportedSuiteException">The suite is unknown.</exception>
    public static PublicIdentity Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        byte[] data;
        try
        {
            data = Base64Url.DecodeFromChars(text);
        }
        catch (FormatException ex)
        {
            throw new MessageFormatException("The public identity is not valid base64url.", ex);
        }

        return FromBytes(data);
    }

    /// <summary>Decodes an identity from <see cref="ToString"/> output, returning <see langword="false"/> if it is invalid or of an unknown suite.</summary>
    public static bool TryParse(string? text, [NotNullWhen(true)] out PublicIdentity? identity)
    {
        identity = null;
        if (text is null)
        {
            return false;
        }

        try
        {
            identity = Parse(text);
            return true;
        }
        catch (SecureMessagingException)
        {
            return false;
        }
    }

    /// <summary>Encodes the identity: version, suite, signing key, agreement key and, if rotatable, the next-key commitment.</summary>
    public byte[] ToBytes() => (byte[])encoding.Clone();

    /// <summary>The base64url encoding of <see cref="ToBytes"/>, suitable for URLs and QR codes.</summary>
    public override string ToString() => Base64Url.EncodeToString(encoding);

    /// <inheritdoc/>
    public bool Equals(PublicIdentity? other) => other is not null && encoding.AsSpan().SequenceEqual(other.encoding);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as PublicIdentity);

    /// <inheritdoc/>
    public override int GetHashCode() => BinaryPrimitives.ReadInt32LittleEndian(fingerprint);

    /// <summary>The signing public key as a browser key, for verifying signatures.</summary>
    internal async ValueTask<CryptoKey> GetVerifyKeyAsync(ISubtleCrypto subtle) =>
        verifyKey ??= await ImportAsync(subtle, SigningKey, Suite.SigningKeyImport, KeyUsages.Verify).ConfigureAwait(false);

    /// <summary>The agreement public key as a browser key, for X25519 or ECDH.</summary>
    internal async ValueTask<CryptoKey> GetAgreementKeyAsync(ISubtleCrypto subtle) =>
        agreementPublicKey ??= await ImportAsync(subtle, AgreementKey, Suite.AgreementKeyImport, KeyUsages.None).ConfigureAwait(false);

    private static async Task<CryptoKey> ImportAsync(ISubtleCrypto subtle, ReadOnlyMemory<byte> key, IKeyImportAlgorithm algorithm, KeyUsages usages)
    {
        try
        {
            return await subtle.ImportKeyAsync(KeyFormat.Raw, key, algorithm, true, usages).ConfigureAwait(false);
        }
        catch (WebCryptoException ex) when (ex.Name == "NotSupportedError")
        {
            throw new UnsupportedSuiteException($"This browser does not support {((Algorithm)algorithm).Name}.", ex);
        }
        catch (WebCryptoException ex)
        {
            throw new MessageFormatException($"The public identity's {((Algorithm)algorithm).Name} key is not a valid key.", ex);
        }
    }
}
