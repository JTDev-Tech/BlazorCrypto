namespace BlazorCrypto.Messaging;

/// <summary>
/// An identity's private keys: a signing key pair and an agreement key pair of one suite, held by the browser.
/// Create one with <see cref="ISecureMessenger.CreateIdentityAsync(CipherSuite, bool, bool)"/>, or get it back from a wrapped blob with
/// <see cref="Protection.IIdentityProtector"/>. The private keys can only leave the browser wrapped.
/// </summary>
public sealed class PrivateIdentity : IDisposable
{
    private readonly CryptoKey signingKey;
    private readonly CryptoKey agreementKey;
    private NextKeys? next;
    private bool disposed;

    internal PrivateIdentity(PublicIdentity publicIdentity, CryptoKey signingKey, CryptoKey agreementKey, bool extractable, NextKeys? next = null)
    {
        if (next is not null && !publicIdentity.CommitsTo(next.PublicKeys))
        {
            throw new MessageFormatException("The next keys are not the ones the identity committed to.");
        }

        PublicIdentity = publicIdentity;
        this.signingKey = signingKey;
        this.agreementKey = agreementKey;
        Extractable = extractable;
        this.next = next;
    }

    /// <summary>The public half, to give to the other party.</summary>
    public PublicIdentity PublicIdentity { get; }

    /// <summary>The identity's cipher suite.</summary>
    public CipherSuite Suite => PublicIdentity.Suite;

    /// <summary>
    /// Whether the private keys can be wrapped. <see cref="Protection.IIdentityProtector"/> needs this to create a
    /// PIN blob or a password backup.
    /// </summary>
    public bool Extractable { get; }

    /// <summary>
    /// Whether this object holds the next keys the identity committed to (section 4.1), so it can revoke a rotatable
    /// identity with <see cref="ISecureMessenger.RevokeAsync"/>. True for a rotatable identity just created, restored
    /// from its password backup, or just rotated to; false for one unlocked with a PIN, because the PIN blob never
    /// holds the next keys.
    /// </summary>
    public bool HasNextKeys
    {
        get
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return next is not null;
        }
    }

    /// <summary>
    /// Whether <see cref="ISecureMessenger.RotateAsync"/> can rotate this object: it holds its next keys
    /// (<see cref="HasNextKeys"/>) and they and its own keys are extractable, so the new identity can be backed up.
    /// Restore the password backup with <c>extractable: true</c> to rotate.
    /// </summary>
    public bool CanRotate
    {
        get
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return next is not null && Extractable && next.SigningKey.Extractable && next.AgreementKey.Extractable;
        }
    }

    /// <summary>The next keys, or <see langword="null"/> if this object doesn't hold them.</summary>
    internal NextKeys? Next
    {
        get
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return next;
        }
    }

    /// <summary>Hands the next keys to the identity they become; this object can no longer rotate.</summary>
    internal NextKeys TakeNext()
    {
        NextKeys keys = Next ?? throw new InvalidOperationException("This identity doesn't hold its next keys.");
        next = null;
        return keys;
    }

    /// <summary>The signing private key.</summary>
    internal CryptoKey SigningKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return signingKey;
        }
    }

    /// <summary>The agreement private key.</summary>
    internal CryptoKey AgreementKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return agreementKey;
        }
    }

    /// <summary>Releases the browser key handles.</summary>
    public void Dispose()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        signingKey.Dispose();
        agreementKey.Dispose();
        next?.Dispose();
        next = null;
    }
}

/// <summary>The keys a rotatable identity committed to: their public half (without a commitment) and private keys.</summary>
internal sealed class NextKeys(PublicIdentity publicKeys, CryptoKey signingKey, CryptoKey agreementKey) : IDisposable
{
    public PublicIdentity PublicKeys { get; } = publicKeys;

    public CryptoKey SigningKey { get; } = signingKey;

    public CryptoKey AgreementKey { get; } = agreementKey;

    public void Dispose()
    {
        SigningKey.Dispose();
        AgreementKey.Dispose();
    }
}
