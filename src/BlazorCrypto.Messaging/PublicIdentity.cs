namespace BlazorCrypto.Messaging;

/// <summary>
/// The public half of an identity: its suite and its signing and agreement public keys. Plain data that can be
/// shared, stored and compared. See section 4 of docs/messaging-design.md.
/// </summary>
public sealed class PublicIdentity : IEquatable<PublicIdentity>
{
    private PublicIdentity()
    {
    }

    /// <summary>The identity's cipher suite.</summary>
    public CipherSuite Suite => throw new NotImplementedException();

    /// <summary>The raw signing public key (Ed25519, or uncompressed P-256).</summary>
    public ReadOnlyMemory<byte> SigningKey => throw new NotImplementedException();

    /// <summary>The raw agreement public key (X25519, or uncompressed P-256).</summary>
    public ReadOnlyMemory<byte> AgreementKey => throw new NotImplementedException();

    /// <summary>The 32-byte fingerprint that names this identity inside messages.</summary>
    public ReadOnlyMemory<byte> Fingerprint => throw new NotImplementedException();

    /// <summary>Decodes an identity from <see cref="ToBytes"/> output.</summary>
    /// <exception cref="MessageFormatException">The data is not a valid public identity.</exception>
    public static PublicIdentity FromBytes(ReadOnlySpan<byte> data) => throw new NotImplementedException();

    /// <summary>Decodes an identity from <see cref="ToString"/> output (base64url).</summary>
    /// <exception cref="MessageFormatException">The text is not a valid public identity.</exception>
    public static PublicIdentity Parse(string text) => throw new NotImplementedException();

    /// <summary>Decodes an identity from <see cref="ToString"/> output, returning <see langword="false"/> if it is invalid.</summary>
    public static bool TryParse(string? text, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out PublicIdentity? identity) =>
        throw new NotImplementedException();

    /// <summary>Encodes the identity: version, suite, signing key, agreement key.</summary>
    public byte[] ToBytes() => throw new NotImplementedException();

    /// <summary>The base64url encoding of <see cref="ToBytes"/>, suitable for URLs and QR codes.</summary>
    public override string ToString() => throw new NotImplementedException();

    /// <inheritdoc/>
    public bool Equals(PublicIdentity? other) => throw new NotImplementedException();

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as PublicIdentity);

    /// <inheritdoc/>
    public override int GetHashCode() => throw new NotImplementedException();
}
