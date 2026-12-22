using BlazorCrypto.Messaging;
using BlazorCrypto.Messaging.Internal;
using BlazorCrypto.Messaging.Protection;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.BrowserTests.App;

/// <summary>Rotating and revoking identities (design sections 4.1 and 4.2), against real Web Crypto.</summary>
internal sealed class RotationTests(ICrypto crypto, CipherSuite suite)
{
    private const string Pin = "246810";
    private const string Password = "correct horse battery staple";

    private readonly SecureMessenger messenger = new(crypto, Options.Create(new SecureMessagingOptions()));

    private readonly IdentityProtector protector = new(crypto, new IndexedDbDeviceKeyStore(), Options.Create(new IdentityProtectionOptions
    {
        PinIterations = IdentityProtectionOptions.MinIterations,
        PasswordIterations = IdentityProtectionOptions.MinIterations,
    }));

    public IEnumerable<(string Name, Func<Task> Test)> All()
    {
        yield return ("rotatable identities: opt-in, extractable, fingerprint covers the flag", Creation);
        yield return ("rotate: the statement verifies, the new identity has the committed keys and can rotate again", Rotate);
        yield return ("the next keys are only in the password backup: a PIN-unlocked identity can't rotate or back up", BackupOnly);
        yield return ("a statement for keys the identity didn't commit to is rejected", WrongKeys);
        yield return ("an identity created without the flag can't be rotated, only revoked by its own key", FixedIdentity);
        yield return ("revoking a rotatable identity needs its next keys", RevokeRotatable);
        yield return ("every changed byte of a statement is rejected", Tampering);
        yield return ("following a chain: order, unrelated statements, replays, revocation", Follow);
        yield return ("conflicting statements are reported", Conflicts);
        yield return ("after rotating, old messages still open and verify", Messages);
    }

    private Task<PrivateIdentity> RotatableAsync() => messenger.CreateIdentityAsync(suite, extractable: true, rotatable: true);

    private async Task<byte[]> SignAsync(CryptoKey key, byte[] body) =>
        await crypto.Subtle.SignAsync(suite.SignAlgorithm, key, RotationFormat.SignedData(body));

    private async Task Creation()
    {
        using PrivateIdentity fixedIdentity = await messenger.CreateIdentityAsync(suite, extractable: true);
        using PrivateIdentity rotatable = await RotatableAsync();
        Check.True(!fixedIdentity.PublicIdentity.IsRotatable && !fixedIdentity.CanRotate, "not rotatable by default");
        Check.True(rotatable.PublicIdentity.IsRotatable && rotatable.CanRotate, "rotatable");
        Check.Equal(fixedIdentity.PublicIdentity.ToBytes().Length + 32, rotatable.PublicIdentity.ToBytes().Length, "32 more bytes");
        Check.True(rotatable.PublicIdentity.CommitsTo(rotatable.Next!.PublicKeys), "commits to its next keys");
        Check.True(!rotatable.PublicIdentity.Fingerprint.Span.SequenceEqual(rotatable.PublicIdentity.WithoutCommitment().Fingerprint.Span), "fingerprint");
        Check.Throws<ArgumentException>(() => messenger.CreateIdentityAsync(suite, extractable: false, rotatable: true).GetAwaiter().GetResult());
    }

    private async Task Rotate()
    {
        using PrivateIdentity old = await RotatableAsync();
        PublicIdentity committed = old.Next!.PublicKeys;
        IdentityRotation rotation = await messenger.RotateAsync(old);
        using PrivateIdentity fresh = rotation.NewIdentity;

        Check.True(!old.CanRotate, "the old object handed its next keys over");
        await Check.ThrowsAsync<InvalidOperationException>(() => messenger.RotateAsync(old));
        Check.Equal(committed, fresh.PublicIdentity.WithoutCommitment(), "the new identity has the committed keys");
        Check.True(fresh.PublicIdentity.IsRotatable && fresh.CanRotate && fresh.Extractable, "rotatable again");

        RotationStatement verified = await messenger.VerifyRotationAsync(rotation.Statement.Data);
        Check.Equal(RotationKind.Rotate, verified.Kind);
        Check.Equal(old.PublicIdentity, verified.Identity);
        Check.Equal(fresh.PublicIdentity, verified.NewIdentity);
        Check.Equal(rotation.Statement.IssuedAt, verified.IssuedAt);

        // The last rotation: the new identity has no commitment, so it can't rotate again.
        IdentityRotation last = await messenger.RotateAsync(fresh, rotatable: false);
        using PrivateIdentity final = last.NewIdentity;
        Check.True(!final.PublicIdentity.IsRotatable && !final.CanRotate, "final");
        Check.Equal(final.PublicIdentity, (await messenger.VerifyRotationAsync(last.Statement.Data)).NewIdentity);
        await Check.ThrowsAsync<InvalidOperationException>(() => messenger.RotateAsync(final));
    }

    private async Task BackupOnly()
    {
        using PrivateIdentity created = await RotatableAsync();
        PasswordProtectedIdentity backup = await protector.CreateBackupAsync(created, Password);
        PinProtectedIdentity pinBlob = await protector.ProtectWithPinAsync(created, Pin);

        using PrivateIdentity unlocked = await protector.UnlockWithPinAsync(pinBlob, Pin, extractable: true);
        Check.True(unlocked.PublicIdentity.IsRotatable && !unlocked.HasNextKeys && !unlocked.CanRotate, "a PIN blob has no next keys");
        await Check.ThrowsAsync<InvalidOperationException>(() => messenger.RotateAsync(unlocked));
        await Check.ThrowsAsync<InvalidOperationException>(() => messenger.RevokeAsync(unlocked));
        await Check.ThrowsAsync<InvalidOperationException>(() => protector.CreateBackupAsync(unlocked, Password));
        await protector.ForgetDeviceAsync(pinBlob);

        // Restoring the backup brings the next keys back; a non-extractable restore can't rotate to a backup-able identity.
        using PrivateIdentity restored = await protector.RestoreBackupAsync(PasswordProtectedIdentity.FromBytes(backup.ToBytes()), Password, extractable: true);
        Check.True(restored.CanRotate, "restored with its next keys");
        using PrivateIdentity restoredFixed = await protector.RestoreBackupAsync(backup, Password);
        Check.True(restoredFixed.HasNextKeys && !restoredFixed.CanRotate, "a non-extractable restore holds its next keys but can't rotate");
        await Check.ThrowsAsync<InvalidOperationException>(() => messenger.RotateAsync(restoredFixed));
        Check.Equal(RotationKind.Revoke, (await messenger.VerifyRotationAsync((await messenger.RevokeAsync(restoredFixed)).Data)).Kind, "but it can revoke");

        IdentityRotation rotation = await messenger.RotateAsync(restored);
        using PrivateIdentity fresh = rotation.NewIdentity;
        Check.Equal(fresh.PublicIdentity, (await messenger.VerifyRotationAsync(rotation.Statement.Data)).NewIdentity);

        // The new identity is backed up like any other, with its own next keys.
        PasswordProtectedIdentity freshBackup = await protector.CreateBackupAsync(fresh, Password);
        using PrivateIdentity freshRestored = await protector.RestoreBackupAsync(freshBackup, Password, extractable: true);
        Check.True(freshRestored.CanRotate, "the new identity's backup holds its next keys");
        await Check.ThrowsAsync<IncorrectPasswordException>(() => protector.RestoreBackupAsync(freshBackup, "wrong password"));
    }

    private async Task WrongKeys()
    {
        // A thief with the current key and keys of their own: both signatures are valid, but not the committed keys.
        using PrivateIdentity victim = await RotatableAsync();
        using PrivateIdentity thief = await messenger.CreateIdentityAsync(suite, extractable: false);
        byte[] body = RotationFormat.BuildBody(RotationKind.Rotate, DateTimeOffset.UtcNow, victim.PublicIdentity, thief.PublicIdentity);
        byte[] forged = [.. body, .. await SignAsync(victim.SigningKey, body), .. await SignAsync(thief.SigningKey, body)];
        Exception ex = await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.VerifyRotationAsync(forged));
        Check.True(ex.Message.Contains("committed", StringComparison.Ordinal), ex.Message);

        // The committed keys, but signed by someone else in their place.
        PublicIdentity committed = victim.Next!.PublicKeys;
        byte[] body2 = RotationFormat.BuildBody(RotationKind.Rotate, DateTimeOffset.UtcNow, victim.PublicIdentity, committed);
        byte[] wrongSigner = [.. body2, .. await SignAsync(victim.SigningKey, body2), .. await SignAsync(thief.SigningKey, body2)];
        await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.VerifyRotationAsync(wrongSigner));

        // Signed by the committed keys alone, with the old signature from someone else.
        byte[] noOld = [.. body2, .. await SignAsync(thief.SigningKey, body2), .. await SignAsync(victim.Next!.SigningKey, body2)];
        await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.VerifyRotationAsync(noOld));
    }

    private async Task FixedIdentity()
    {
        using PrivateIdentity fixedIdentity = await messenger.CreateIdentityAsync(suite, extractable: false);
        using PrivateIdentity other = await messenger.CreateIdentityAsync(suite, extractable: false);
        await Check.ThrowsAsync<InvalidOperationException>(() => messenger.RotateAsync(fixedIdentity));

        // Any rotation of it, however well signed, is rejected.
        byte[] body = RotationFormat.BuildBody(RotationKind.Rotate, DateTimeOffset.UtcNow, fixedIdentity.PublicIdentity, other.PublicIdentity);
        byte[] rotation = [.. body, .. await SignAsync(fixedIdentity.SigningKey, body), .. await SignAsync(other.SigningKey, body)];
        await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.VerifyRotationAsync(rotation));
        byte[] revokeWithSuccessor = RotationFormat.BuildBody(RotationKind.Revoke, DateTimeOffset.UtcNow, fixedIdentity.PublicIdentity, other.PublicIdentity);
        await Check.ThrowsAsync<MessageAuthenticationException>(async () => await messenger.VerifyRotationAsync(
            (byte[])[.. revokeWithSuccessor, .. await SignAsync(fixedIdentity.SigningKey, revokeWithSuccessor), .. await SignAsync(other.SigningKey, revokeWithSuccessor)]));

        // Its own key alone can revoke it; someone else's can't.
        RotationStatement revoked = await messenger.RevokeAsync(fixedIdentity);
        Check.Equal(RotationKind.Revoke, (await messenger.VerifyRotationAsync(revoked.Data)).Kind);
        Check.Equal(12 + fixedIdentity.PublicIdentity.ToBytes().Length + 2 + 64, revoked.Data.Length, "one signature");
        byte[] revokeBody = RotationFormat.BuildBody(RotationKind.Revoke, DateTimeOffset.UtcNow, fixedIdentity.PublicIdentity, null);
        await Check.ThrowsAsync<MessageAuthenticationException>(async () => await messenger.VerifyRotationAsync(
            (byte[])[.. revokeBody, .. await SignAsync(other.SigningKey, revokeBody)]));
    }

    private async Task RevokeRotatable()
    {
        using PrivateIdentity identity = await RotatableAsync();
        RotationStatement revoked = await messenger.RevokeAsync(identity);
        RotationStatement verified = await messenger.VerifyRotationAsync(revoked.Data);
        Check.Equal(RotationKind.Revoke, verified.Kind);
        Check.True(verified.NewIdentity is null, "no successor");
        Check.True((await messenger.FollowRotationsAsync(identity.PublicIdentity, [revoked.Data])).IsRevoked, "followed");

        // The current key alone, as a thief would have it, can't revoke a rotatable identity.
        byte[] body = RotationFormat.BuildBody(RotationKind.Revoke, DateTimeOffset.UtcNow, identity.PublicIdentity, null);
        await Check.ThrowsAsync<MessageAuthenticationException>(async () => await messenger.VerifyRotationAsync(
            (byte[])[.. body, .. await SignAsync(identity.SigningKey, body)]));

        // A revocation names the committed keys without a commitment of their own.
        using PrivateIdentity committedRotatable = await RotatableAsync();
        PublicIdentity withCommitment = new(suite, identity.Next!.PublicKeys.SigningKey.Span, identity.Next!.PublicKeys.AgreementKey.Span, committedRotatable.PublicIdentity.NextKeyCommitment.Span);
        byte[] body2 = RotationFormat.BuildBody(RotationKind.Revoke, DateTimeOffset.UtcNow, identity.PublicIdentity, withCommitment);
        await Check.ThrowsAsync<MessageFormatException>(async () => await messenger.VerifyRotationAsync(
            (byte[])[.. body2, .. await SignAsync(identity.SigningKey, body2), .. await SignAsync(identity.Next!.SigningKey, body2)]));
    }

    private async Task Tampering()
    {
        using PrivateIdentity identity = await RotatableAsync();
        IdentityRotation rotation = await messenger.RotateAsync(identity);
        rotation.NewIdentity.Dispose();
        byte[] statement = rotation.Statement.Data.ToArray();
        for (int i = 0; i < statement.Length; i++)
        {
            byte[] changed = (byte[])statement.Clone();
            changed[i] ^= 0x01;
            await Check.ThrowsAsync<SecureMessagingException>(() => messenger.VerifyRotationAsync(changed));
        }

        await Check.ThrowsAsync<SecureMessagingException>(() => messenger.VerifyRotationAsync(statement.AsMemory(0, statement.Length - 1)));
        await Check.ThrowsAsync<SecureMessagingException>(async () => await messenger.VerifyRotationAsync((byte[])[.. statement, 0]));
    }

    private async Task Follow()
    {
        using PrivateIdentity first = await RotatableAsync();
        PublicIdentity id0 = first.PublicIdentity;
        IdentityRotation r1 = await messenger.RotateAsync(first);
        using PrivateIdentity second = r1.NewIdentity;
        IdentityRotation r2 = await messenger.RotateAsync(second);
        using PrivateIdentity third = r2.NewIdentity;
        using PrivateIdentity stranger = await RotatableAsync();
        IdentityRotation unrelated = await messenger.RotateAsync(stranger);
        unrelated.NewIdentity.Dispose();

        // Any order; statements about other identities are ignored.
        RotationResult result = await messenger.FollowRotationsAsync(id0, [r2.Statement.Data, unrelated.Statement.Data, r1.Statement.Data]);
        Check.Equal(third.PublicIdentity, result.Current, "latest");
        Check.True(!result.IsRevoked && result.Rotated, "rotated, not revoked");
        Check.True(result.Previous.SequenceEqual([id0, second.PublicIdentity]), "previous, oldest first");

        // A contact already on the second identity: the first statement is a replay and changes nothing.
        RotationResult fromSecond = await messenger.FollowRotationsAsync(second.PublicIdentity, [r1.Statement.Data, r2.Statement.Data]);
        Check.Equal(third.PublicIdentity, fromSecond.Current, "from the second");
        Check.Equal(1, fromSecond.Previous.Count, "one step");
        RotationResult nothing = await messenger.FollowRotationsAsync(third.PublicIdentity, [r1.Statement.Data, r2.Statement.Data]);
        Check.True(!nothing.Rotated && nothing.Current.Equals(third.PublicIdentity), "replays don't move the latest identity");

        // The same statement twice is fine; a revocation ends the chain.
        RotationStatement revoked = await messenger.RevokeAsync(third);
        RotationResult ended = await messenger.FollowRotationsAsync(id0, [r1.Statement.Data, r1.Statement.Data, r2.Statement.Data, revoked.Data]);
        Check.True(ended.IsRevoked && ended.Current.Equals(third.PublicIdentity), "revoked");

        // An invalid statement in the set is an error, not silently skipped.
        byte[] broken = r1.Statement.Data.ToArray();
        broken[^1] ^= 0x01;
        await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.FollowRotationsAsync(id0, [broken, r2.Statement.Data]));
    }

    private async Task Conflicts()
    {
        // The owner restores the backup on two devices and rotates on both: same keys, different commitments.
        using PrivateIdentity created = await RotatableAsync();
        PasswordProtectedIdentity backup = await protector.CreateBackupAsync(created, Password);
        using PrivateIdentity deviceA = await protector.RestoreBackupAsync(backup, Password, extractable: true);
        using PrivateIdentity deviceB = await protector.RestoreBackupAsync(backup, Password, extractable: true);
        IdentityRotation a = await messenger.RotateAsync(deviceA);
        IdentityRotation b = await messenger.RotateAsync(deviceB);
        a.NewIdentity.Dispose();
        b.NewIdentity.Dispose();
        await messenger.VerifyRotationAsync(a.Statement.Data);
        await messenger.VerifyRotationAsync(b.Statement.Data);
        await Check.ThrowsAsync<RotationConflictException>(() => messenger.FollowRotationsAsync(created.PublicIdentity, [a.Statement.Data, b.Statement.Data]));

        // Rotated and revoked.
        RotationStatement revoked = await messenger.RevokeAsync(created);
        await Check.ThrowsAsync<RotationConflictException>(() => messenger.FollowRotationsAsync(created.PublicIdentity, [revoked.Data, a.Statement.Data]));

        // A conflict about an identity off the chain being followed is ignored.
        using PrivateIdentity contact = await RotatableAsync();
        IdentityRotation contactRotation = await messenger.RotateAsync(contact);
        using PrivateIdentity contactNext = contactRotation.NewIdentity;
        RotationResult followed = await messenger.FollowRotationsAsync(
            contact.PublicIdentity, [a.Statement.Data, contactRotation.Statement.Data, b.Statement.Data, revoked.Data]);
        Check.Equal(contactNext.PublicIdentity, followed.Current, "followed despite an unrelated conflict");
    }

    private async Task Messages()
    {
        using PrivateIdentity contact = await messenger.CreateIdentityAsync(suite, extractable: false);
        using PrivateIdentity old = await RotatableAsync();
        SealedMessage before = await messenger.SealAsync(new ChatMessage("before"), MessagingJson.Default.ChatMessage, old, contact.PublicIdentity);
        SealedMessage toOld = await messenger.SealAsync(new ChatMessage("to old"), MessagingJson.Default.ChatMessage, contact, old.PublicIdentity);

        IdentityRotation rotation = await messenger.RotateAsync(old);
        using PrivateIdentity fresh = rotation.NewIdentity;
        SealedMessage after = await messenger.SealAsync(new ChatMessage("after"), MessagingJson.Default.ChatMessage, fresh, contact.PublicIdentity);
        SealedMessage toNew = await messenger.SealAsync(new ChatMessage("to new"), MessagingJson.Default.ChatMessage, contact, fresh.PublicIdentity);

        // The contact verifies old and new messages against the identity each was signed with.
        Check.Equal("before", (await messenger.OpenAsync(before.Data, MessagingJson.Default.ChatMessage, contact, old.PublicIdentity)).Message.Text);
        Check.Equal("after", (await messenger.OpenAsync(after.Data, MessagingJson.Default.ChatMessage, contact, fresh.PublicIdentity)).Message.Text);
        await Check.ThrowsAsync<UnknownSenderException>(() => messenger.OpenAsync(after.Data, MessagingJson.Default.ChatMessage, contact, old.PublicIdentity));

        // The old private identity still opens messages sealed to it; the new one opens messages sealed to it.
        Check.Equal("to old", (await messenger.OpenAsync(toOld.Data, MessagingJson.Default.ChatMessage, old, contact.PublicIdentity)).Message.Text);
        Check.Equal("to new", (await messenger.OpenAsync(toNew.Data, MessagingJson.Default.ChatMessage, fresh, contact.PublicIdentity)).Message.Text);
        await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.OpenAsync(toOld.Data, MessagingJson.Default.ChatMessage, fresh, contact.PublicIdentity));
    }
}
