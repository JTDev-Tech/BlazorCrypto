using BlazorCrypto.Messaging.Internal;

namespace BlazorCrypto.Messaging;

/// <summary>Rotating and revoking identities (section 4.1 and 4.2 of docs/messaging-design.md).</summary>
public sealed partial class SecureMessenger
{
    /// <inheritdoc/>
    public async Task<IdentityRotation> RotateAsync(PrivateIdentity identity, bool rotatable = true)
    {
        ArgumentNullException.ThrowIfNull(identity);
        NextKeys next = RequireNextKeys(identity, "rotate");
        if (!identity.CanRotate)
        {
            throw new InvalidOperationException(
                "The identity's keys are not extractable, so the new identity couldn't be backed up. Restore it from the password backup with extractable: true.");
        }

        CipherSuite suite = identity.Suite;
        NextKeys? nextNext = rotatable ? await GenerateKeysAsync(suite, extractable: true).ConfigureAwait(false) : null;
        try
        {
            PublicIdentity successor = nextNext is null
                ? next.PublicKeys
                : new PublicIdentity(suite, next.PublicKeys.SigningKey.Span, next.PublicKeys.AgreementKey.Span, PublicIdentity.Commitment(nextNext.PublicKeys));
            RotationStatement statement = await CreateStatementAsync(RotationKind.Rotate, identity, successor, next).ConfigureAwait(false);

            NextKeys keys = identity.TakeNext();
            return new IdentityRotation(statement, new PrivateIdentity(successor, keys.SigningKey, keys.AgreementKey, extractable: true, nextNext));
        }
        catch
        {
            nextNext?.Dispose();
            throw;
        }
    }

    /// <inheritdoc/>
    public Task<RotationStatement> RevokeAsync(PrivateIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (!identity.PublicIdentity.IsRotatable)
        {
            // Signed by the identity's own key alone: anyone holding it can retire it, which is what a compromise needs.
            return CreateStatementAsync(RotationKind.Revoke, identity, successor: null, next: null);
        }

        // A rotatable identity is revoked with its next keys too, so a stolen current key alone can't lock its owner out.
        NextKeys next = RequireNextKeys(identity, "revoke");
        return CreateStatementAsync(RotationKind.Revoke, identity, next.PublicKeys, next);
    }

    /// <inheritdoc/>
    public async Task<RotationStatement> VerifyRotationAsync(ReadOnlyMemory<byte> statement)
    {
        RotationFormat.Parsed parsed = RotationFormat.Parse(statement.Span);
        PublicIdentity identity = parsed.Identity;
        PublicIdentity? successor = parsed.Successor;

        if (!identity.IsRotatable)
        {
            if (parsed.Kind != RotationKind.Revoke || successor is not null)
            {
                throw new MessageAuthenticationException("The identity was not created rotatable, so it can't be rotated.");
            }
        }
        else
        {
            if (successor is null)
            {
                throw new MessageAuthenticationException("A rotatable identity can only be rotated or revoked with the next keys it committed to.");
            }

            if (!identity.CommitsTo(successor))
            {
                throw new MessageAuthenticationException("The successor's keys are not the ones the identity committed to.");
            }

            if (parsed.Kind == RotationKind.Revoke && successor.IsRotatable)
            {
                throw new MessageFormatException("A revocation names the committed keys without a commitment of their own.");
            }
        }

        byte[] signedData = RotationFormat.SignedData(parsed.Body);
        await VerifyStatementSignatureAsync(identity, parsed.IdentitySignature, signedData).ConfigureAwait(false);
        if (successor is not null)
        {
            await VerifyStatementSignatureAsync(successor, parsed.SuccessorSignature!, signedData).ConfigureAwait(false);
        }

        return new RotationStatement(
            statement.ToArray(), parsed.Kind, identity, parsed.Kind == RotationKind.Rotate ? successor : null, parsed.IssuedAt);
    }

    /// <inheritdoc/>
    public async Task<RotationResult> FollowRotationsAsync(PublicIdentity identity, IEnumerable<ReadOnlyMemory<byte>> statements)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(statements);

        // Verify everything first, then index by the identity each statement is about. Disagreements are only an
        // error for identities on the chain being followed: statements about other identities are ignored.
        var byIdentity = new Dictionary<PublicIdentity, List<RotationStatement>>();
        foreach (ReadOnlyMemory<byte> data in statements)
        {
            RotationStatement verified = await VerifyRotationAsync(data).ConfigureAwait(false);
            if (!byIdentity.TryGetValue(verified.Identity, out List<RotationStatement>? list))
            {
                byIdentity[verified.Identity] = list = [];
            }

            list.Add(verified);
        }

        var previous = new List<PublicIdentity>();
        var seen = new HashSet<PublicIdentity> { identity };
        PublicIdentity current = identity;
        while (byIdentity.TryGetValue(current, out List<RotationStatement>? found))
        {
            RotationStatement statement = found[0];
            if (found.Exists(other => !SameOutcome(statement, other)))
            {
                throw new RotationConflictException(
                    $"Two valid statements disagree about the identity with fingerprint {Convert.ToHexStringLower(current.Fingerprint.Span)}.");
            }

            if (statement.Kind == RotationKind.Revoke)
            {
                return new RotationResult(current, IsRevoked: true, previous);
            }

            PublicIdentity successor = statement.NewIdentity!;
            if (!seen.Add(successor))
            {
                throw new RotationConflictException("The rotation statements lead back to an identity they had already left.");
            }

            previous.Add(current);
            current = successor;
        }

        return new RotationResult(current, IsRevoked: false, previous);
    }

    private static bool SameOutcome(RotationStatement a, RotationStatement b) =>
        a.Kind == b.Kind && Equals(a.NewIdentity, b.NewIdentity);

    private static NextKeys RequireNextKeys(PrivateIdentity identity, string action)
    {
        if (!identity.PublicIdentity.IsRotatable)
        {
            throw new InvalidOperationException($"The identity was not created rotatable, so it can't {action} to new keys.");
        }

        return identity.Next ?? throw new InvalidOperationException(
            $"This identity object doesn't hold its next keys, so it can't {action}. They are only in the password backup: restore it from there.");
    }

    private async Task<RotationStatement> CreateStatementAsync(RotationKind kind, PrivateIdentity identity, PublicIdentity? successor, NextKeys? next)
    {
        CipherSuite suite = identity.Suite;
        DateTimeOffset issuedAt = DateTimeOffset.FromUnixTimeMilliseconds(options.TimeProvider.GetUtcNow().ToUnixTimeMilliseconds());
        byte[] body = RotationFormat.BuildBody(kind, issuedAt, identity.PublicIdentity, successor);
        byte[] signedData = RotationFormat.SignedData(body);
        byte[] identitySignature = await subtle.SignAsync(suite.SignAlgorithm, identity.SigningKey, signedData).ConfigureAwait(false);
        byte[] successorSignature = next is null ? [] : await subtle.SignAsync(suite.SignAlgorithm, next.SigningKey, signedData).ConfigureAwait(false);
        byte[] data = [.. body, .. identitySignature, .. successorSignature];
        return new RotationStatement(data, kind, identity.PublicIdentity, kind == RotationKind.Rotate ? successor : null, issuedAt);
    }

    private async Task VerifyStatementSignatureAsync(PublicIdentity signer, byte[] signature, byte[] signedData)
    {
        CryptoKey verifyKey = await signer.GetVerifyKeyAsync(subtle).ConfigureAwait(false);
        bool valid;
        try
        {
            valid = await subtle.VerifyAsync(signer.Suite.SignAlgorithm, verifyKey, signature, signedData).ConfigureAwait(false);
        }
        catch (WebCryptoException ex)
        {
            throw new MessageAuthenticationException("The rotation statement's signature could not be verified.", ex);
        }

        if (!valid)
        {
            throw new MessageAuthenticationException("The rotation statement's signature is not valid.");
        }
    }
}
