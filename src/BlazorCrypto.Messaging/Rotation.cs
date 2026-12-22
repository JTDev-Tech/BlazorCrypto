using System.Buffers.Text;

namespace BlazorCrypto.Messaging;

/// <summary>What a rotation statement says about an identity.</summary>
public enum RotationKind : byte
{
    /// <summary>The identity is replaced by its successor, the keys it committed to.</summary>
    Rotate = 0x01,

    /// <summary>The identity is retired with no successor. For a rotatable identity its committed keys are retired too.</summary>
    Revoke = 0x02,
}

/// <summary>
/// A signed statement that an identity has been rotated or revoked (section 4.2 of docs/messaging-design.md), made by
/// <see cref="ISecureMessenger.RotateAsync"/> or <see cref="ISecureMessenger.RevokeAsync"/>. Give it to every contact;
/// they check it with <see cref="ISecureMessenger.VerifyRotationAsync"/>.
/// </summary>
public sealed class RotationStatement
{
    internal RotationStatement(ReadOnlyMemory<byte> data, RotationKind kind, PublicIdentity identity, PublicIdentity? newIdentity, DateTimeOffset issuedAt)
    {
        Data = data;
        Kind = kind;
        Identity = identity;
        NewIdentity = newIdentity;
        IssuedAt = issuedAt;
    }

    /// <summary>The statement's bytes.</summary>
    public ReadOnlyMemory<byte> Data { get; }

    /// <summary>Rotated or revoked.</summary>
    public RotationKind Kind { get; }

    /// <summary>The identity the statement is about.</summary>
    public PublicIdentity Identity { get; }

    /// <summary>The identity that replaces it, for <see cref="RotationKind.Rotate"/>; otherwise <see langword="null"/>.</summary>
    public PublicIdentity? NewIdentity { get; }

    /// <summary>When the statement was made, by its maker's clock.</summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>The base64url encoding of <see cref="Data"/>.</summary>
    public string ToBase64Url() => Base64Url.EncodeToString(Data.Span);
}

/// <summary>The result of <see cref="ISecureMessenger.RotateAsync"/>.</summary>
/// <param name="Statement">The statement to give to every contact.</param>
/// <param name="NewIdentity">
/// The new identity, holding the keys the old one committed to. Extractable. Protect it with a new PIN and make a new
/// password backup of it, replacing the old ones: the old backup still holds the old identity.
/// </param>
public sealed record IdentityRotation(RotationStatement Statement, PrivateIdentity NewIdentity);

/// <summary>Where following an identity's rotation statements led (<see cref="ISecureMessenger.FollowRotationsAsync"/>).</summary>
/// <param name="Current">The latest identity in the chain: the one to seal to, unless <paramref name="IsRevoked"/>.</param>
/// <param name="IsRevoked">Whether <paramref name="Current"/> has been revoked: don't seal to it any more.</param>
/// <param name="Previous">
/// The identities rotated away from, oldest first. Keep them to verify messages they signed, and to recognise their
/// fingerprints in old messages' recipient lists.
/// </param>
public sealed record RotationResult(PublicIdentity Current, bool IsRevoked, IReadOnlyList<PublicIdentity> Previous)
{
    /// <summary>Whether the chain moved past the identity it started from.</summary>
    public bool Rotated => Previous.Count > 0;
}
