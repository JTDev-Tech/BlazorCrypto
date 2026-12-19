using System.Buffers.Binary;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using BlazorCrypto.Messaging.Internal;

namespace BlazorCrypto.Messaging;

/// <summary>
/// The public half of an identity: its suite and its signing and agreement public keys. Plain data that can be
/// shared, stored and compared. See section 4 of docs/messaging-design.md.
/// </summary>
public sealed class PublicIdentity : IEquatable<PublicIdentity>
{
    private readonly byte[] encoding;
    private readonly byte[] fingerprint;

    // Browser keys imported from the raw public keys on first use.
    private CryptoKey? verifyKey;
    private CryptoKey? agreementPublicKey;

    internal PublicIdentity(CipherSuite suite, ReadOnlySpan<byte> signingKey, ReadOnlySpan<byte> agreementKey)
    {
        if (signingKey.Length != suite.SigningKeyLength || agreementKey.Length != suite.AgreementKeyLength)
        {
            throw new MessageFormatException($"The public keys have the wrong length for suite {suite.Name}.");
        }

        Suite = suite;
        encoding = [MessageFormat.Version, suite.Id, .. signingKey, .. agreementKey];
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

    /// <summary>Decodes an identity from <see cref="ToBytes"/> output.</summary>
    /// <exception cref="MessageFormatException">The data is not a valid public identity.</exception>
    /// <exception cref="UnsupportedSuiteException">The suite is unknown.</exception>
    public static PublicIdentity FromBytes(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            throw new MessageFormatException("The public identity is too short.");
        }

        if (data[0] != MessageFormat.Version)
        {
            throw new MessageFormatException($"Unknown public identity version 0x{data[0]:x2}.");
        }

        CipherSuite suite = CipherSuite.FromId(data[1]);
        if (data.Length != 2 + suite.SigningKeyLength + suite.AgreementKeyLength)
        {
            throw new MessageFormatException($"A public identity of suite {suite.Name} is {2 + suite.SigningKeyLength + suite.AgreementKeyLength} bytes, not {data.Length}.");
        }

        return new PublicIdentity(suite, data.Slice(2, suite.SigningKeyLength), data[(2 + suite.SigningKeyLength)..]);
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

    /// <summary>Encodes the identity: version, suite, signing key, agreement key.</summary>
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
