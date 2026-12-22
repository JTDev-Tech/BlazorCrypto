using System.Buffers;
using System.Text.Json;
using BlazorCrypto.Messaging;
using BlazorCrypto.Messaging.Internal;
using BlazorCrypto.Messaging.Protection;
using BlazorCrypto.Messaging.Serialization;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.BrowserTests.App;

/// <summary>
/// Checks the library against the fixed test vectors in docs/test-vectors/messaging-v1.json. They are made by
/// docs/test-vectors/generate.py, a separate Python implementation of the design doc, so these tests compare two
/// implementations of the format rather than the library with itself.
/// </summary>
internal sealed class TestVectorTests(ICrypto crypto, CipherSuite suite)
{
    private static readonly Lazy<JsonDocument> Document = new(() =>
    {
        using Stream stream = typeof(TestVectorTests).Assembly.GetManifestResourceStream("messaging-v1.json")
            ?? throw new InvalidOperationException("The test vectors are not embedded.");
        return JsonDocument.Parse(stream);
    });

    private JsonElement Vectors => Document.Value.RootElement.GetProperty("suites").EnumerateArray()
        .Single(s => s.GetProperty("suite").GetString() == suite.Name);

    public IEnumerable<(string Name, Func<Task> Test)> All()
    {
        yield return ("identities: public identities, fingerprints and the safety number", Identities);
        yield return ("open: the library opens every vector message", Open);
        yield return ("seal: with the vector's ephemeral key, ID and time, the library seals the same message", Seal);
        yield return ("password: the library restores the vector backup", Password);
        yield return ("PIN: the library unlocks the vector blob with its device key", Pin);
        yield return ("disclosure: the moderator opens the vector package, and the library discloses the same package", Disclosure);
        yield return ("rotation: the library verifies and follows the vector statements, makes the same revocations, and restores the backup's next keys", Rotation);
    }

    private static byte[] Hex(JsonElement element, string name) => Convert.FromHexString(element.GetProperty(name).GetString()!);

    private SecureMessenger Messenger(long sentAt = 0) =>
        new(crypto, Options.Create(new SecureMessagingOptions { TimeProvider = new FixedTime(DateTimeOffset.FromUnixTimeMilliseconds(sentAt)) }));

    private async Task<PrivateIdentity> ImportIdentityAsync(JsonElement identity)
    {
        var publicIdentity = PublicIdentity.Parse(identity.GetProperty("publicIdentity").GetString()!);
        CryptoKey signing = await crypto.Subtle.ImportKeyAsync(
            KeyFormat.Pkcs8, Hex(identity, "signingPrivateKeyPkcs8"), suite.SigningKeyImport, false, KeyUsages.Sign);
        CryptoKey agreement = await crypto.Subtle.ImportKeyAsync(
            KeyFormat.Pkcs8, Hex(identity, "agreementPrivateKeyPkcs8"), suite.AgreementKeyImport, false, KeyUsages.DeriveBits);
        return new PrivateIdentity(publicIdentity, signing, agreement, extractable: false);
    }

    private async Task Rotation()
    {
        JsonElement vector = Vectors.GetProperty("rotation");
        PublicIdentity Identity(string name) => PublicIdentity.Parse(vector.GetProperty(name).GetProperty("publicIdentity").GetString()!);
        PublicIdentity r0 = Identity("rotating0"), r1 = Identity("rotating1"), r2 = Identity("rotating2");
        Check.True(r0.IsRotatable && r1.IsRotatable && !r2.IsRotatable, "rotatable flags");
        Check.True(r0.CommitsTo(r1) && r1.CommitsTo(r2), "commitments");
        Check.Hex(vector.GetProperty("rotating0").GetProperty("fingerprint").GetString()!, r0.Fingerprint, "rotatable fingerprint");

        var issuedAt = DateTimeOffset.FromUnixTimeMilliseconds(vector.GetProperty("issuedAt").GetInt64());
        SecureMessenger messenger = Messenger(issuedAt.ToUnixTimeMilliseconds());
        byte[] rotate = Hex(vector, "rotate"), revokeRotatable = Hex(vector, "revokeRotatable"), revokeFixed = Hex(vector, "revokeFixed");
        RotationStatement rotation = await messenger.VerifyRotationAsync(rotate);
        Check.True(rotation.Kind == RotationKind.Rotate && rotation.Identity.Equals(r0) && r1.Equals(rotation.NewIdentity), "rotate");
        Check.Equal(issuedAt, rotation.IssuedAt, "issued at");
        RotationStatement revoked = await messenger.VerifyRotationAsync(revokeRotatable);
        Check.True(revoked.Kind == RotationKind.Revoke && revoked.Identity.Equals(r1), "revoke rotatable");
        using PrivateIdentity alice = await ImportIdentityAsync(Vectors.GetProperty("sender"));
        Check.Equal(alice.PublicIdentity, (await messenger.VerifyRotationAsync(revokeFixed)).Identity, "revoke fixed");

        RotationResult followed = await messenger.FollowRotationsAsync(r0, [revokeRotatable, rotate]);
        Check.True(followed.IsRevoked && followed.Current.Equals(r1) && followed.Previous.SequenceEqual([r0]), "followed");

        // The library makes the same revocations (Ed25519 signatures are deterministic, P-256 ones aren't).
        RotationStatement aliceRevoked = await messenger.RevokeAsync(alice);
        using PrivateIdentity rotating1 = await ImportRotatableAsync(vector.GetProperty("rotating1"), vector.GetProperty("rotating2"));
        RotationStatement r1Revoked = await messenger.RevokeAsync(rotating1);
        if (suite == CipherSuite.X25519Ed25519)
        {
            Check.Bytes(revokeFixed, aliceRevoked.Data, "revoke fixed bytes");
            Check.Bytes(revokeRotatable, r1Revoked.Data, "revoke rotatable bytes");
        }
        else
        {
            int signatures = suite.SignatureLength;
            Check.Bytes(revokeFixed.AsMemory(0, revokeFixed.Length - signatures), aliceRevoked.Data[..^signatures], "revoke fixed body");
            Check.Bytes(revokeRotatable.AsMemory(0, revokeRotatable.Length - (2 * signatures)), r1Revoked.Data[..^(2 * signatures)], "revoke rotatable body");
        }

        // The vector backup restores rotating-0 with its next keys, rotating-1's: rotating to them gives rotating-1's keys.
        JsonElement backup = vector.GetProperty("passwordBackup");
        var protector = new IdentityProtector(crypto, new ProtectionTests.MemoryDeviceKeyStore(crypto.Subtle), Options.Create(new IdentityProtectionOptions()));
        using PrivateIdentity restored = await protector.RestoreBackupAsync(
            PasswordProtectedIdentity.FromBase64Url(backup.GetProperty("blob").GetString()!), backup.GetProperty("password").GetString()!, extractable: true);
        Check.True(restored.PublicIdentity.Equals(r0) && restored.CanRotate, "restored rotatable");
        IdentityRotation rotated = await messenger.RotateAsync(restored, rotatable: false);
        using PrivateIdentity next = rotated.NewIdentity;
        Check.Equal(r1.WithoutCommitment(), next.PublicIdentity, "rotated to the committed keys");
        await messenger.VerifyRotationAsync(rotated.Statement.Data);
    }

    /// <summary>Imports a vector identity together with the next keys it committed to.</summary>
    private async Task<PrivateIdentity> ImportRotatableAsync(JsonElement identity, JsonElement next)
    {
        // Import the next keys as an identity of their own, then hand its keys over (TakeNext's counterpart).
        PrivateIdentity nextKeys = await ImportIdentityAsync(next);
        PrivateIdentity current = await ImportIdentityAsync(identity);
        return new PrivateIdentity(current.PublicIdentity, current.SigningKey, current.AgreementKey, extractable: false,
            new NextKeys(nextKeys.PublicIdentity, nextKeys.SigningKey, nextKeys.AgreementKey));
    }

    private async Task Identities()
    {
        var sender = PublicIdentity.Parse(Vectors.GetProperty("sender").GetProperty("publicIdentity").GetString()!);
        var recipient = PublicIdentity.Parse(Vectors.GetProperty("recipient").GetProperty("publicIdentity").GetString()!);
        Check.Equal(suite, sender.Suite);
        Check.Hex(Vectors.GetProperty("sender").GetProperty("fingerprint").GetString()!, sender.Fingerprint, "sender fingerprint");
        Check.Hex(Vectors.GetProperty("recipient").GetProperty("fingerprint").GetString()!, recipient.Fingerprint, "recipient fingerprint");
        Check.Equal(Vectors.GetProperty("safetyNumber").GetString(), SafetyNumber.Compute(sender, recipient), "safety number");

        // The private keys belong to the public identity: a message sealed with them opens.
        using PrivateIdentity alice = await ImportIdentityAsync(Vectors.GetProperty("sender"));
        using PrivateIdentity bob = await ImportIdentityAsync(Vectors.GetProperty("recipient"));
        SecureMessenger messenger = Messenger();
        SealedMessage sealedMessage = await messenger.SealAsync(new Raw((byte[])[1, 2, 3], []), new RawSerializer(), alice, bob.PublicIdentity);
        OpenedMessage<Raw> opened = await messenger.OpenAsync(sealedMessage.Data, new RawSerializer(), bob, alice.PublicIdentity);
        Check.Bytes((byte[])[1, 2, 3], opened.Message.Content, "content");
    }

    private static string[] Recipients(JsonElement vector) =>
        [.. vector.GetProperty("recipients").EnumerateArray().Select(r => r.GetString()!)];

    private static int[] Removed(JsonElement vector) => [.. vector.GetProperty("removed").EnumerateArray().Select(r => r.GetInt32())];

    private async Task Open()
    {
        using PrivateIdentity bob = await ImportIdentityAsync(Vectors.GetProperty("recipient"));
        using PrivateIdentity aliceKeys = await ImportIdentityAsync(Vectors.GetProperty("sender"));
        var parties = new Dictionary<string, PrivateIdentity> { ["recipient"] = bob, ["sender"] = aliceKeys };
        PublicIdentity alice = aliceKeys.PublicIdentity;
        foreach (JsonElement vector in Vectors.GetProperty("messages").EnumerateArray())
        {
            string name = vector.GetProperty("name").GetString()!;
            string[] recipients = Recipients(vector);
            int[] removed = Removed(vector);
            bool[] presence = [.. SealedMessage.GetRecipientPresence(Hex(vector, "sealed"))];
            Check.True(presence.SequenceEqual(recipients.Select((_, i) => !removed.Contains(i))), $"{name}: recipient presence");

            // Anyone not a present recipient can't open it.
            foreach (string party in parties.Keys.Where(p => !recipients.Where((_, i) => !removed.Contains(i)).Contains(p)))
            {
                await Check.ThrowsAsync<MessageAuthenticationException>(() =>
                    Messenger().OpenAsync(Hex(vector, "sealed"), new RawSerializer(), parties[party], alice));
            }

            foreach (string party in recipients.Where((_, i) => !removed.Contains(i)))
            {
                OpenedMessage<Raw> opened = await Messenger().OpenAsync(Hex(vector, "sealed"), new RawSerializer(), parties[party], alice);
                Check.Equal(recipients.Length, opened.RecipientFingerprints.Count, $"{name} as {party}: recipient count");
                for (int i = 0; i < recipients.Length; i++)
                {
                    Check.Hex(Vectors.GetProperty(recipients[i]).GetProperty("fingerprint").GetString()!, opened.RecipientFingerprints[i], $"{name} as {party}: recipient {i}");
                }

                CheckOpened(vector, opened, alice, $"{name} as {party}");
            }
        }
    }

    private static void CheckOpened(JsonElement vector, OpenedMessage<Raw> opened, PublicIdentity alice, string name)
    {
        Check.Equal(alice, opened.Sender, $"{name}: sender");
        Check.Bytes(Hex(vector, "content"), opened.Message.Content, $"{name}: content");
        string[] attachments = [.. vector.GetProperty("attachments").EnumerateArray().Select(a => a.GetString()!)];
        Check.Equal(attachments.Length, opened.Message.Attachments.Length, $"{name}: attachment count");
        for (int i = 0; i < attachments.Length; i++)
        {
            Check.Hex(attachments[i], opened.Message.Attachments[i], $"{name}: attachment {i}");
        }

        Check.Equal(new Guid(Hex(vector, "messageId"), bigEndian: true), opened.MessageId, $"{name}: message ID");
        Check.Equal(vector.GetProperty("sentAt").GetInt64(), opened.SentAt.ToUnixTimeMilliseconds(), $"{name}: sent at");
    }

    private async Task Seal()
    {
        using PrivateIdentity alice = await ImportIdentityAsync(Vectors.GetProperty("sender"));
        using PrivateIdentity bob = await ImportIdentityAsync(Vectors.GetProperty("recipient"));
        foreach (JsonElement vector in Vectors.GetProperty("messages").EnumerateArray())
        {
            string name = vector.GetProperty("name").GetString()!;
            byte[] expected = Hex(vector, "sealed");
            byte[] messageId = Hex(vector, "messageId");
            SecureMessenger messenger = Messenger(vector.GetProperty("sentAt").GetInt64());
            var random = new Dictionary<string, byte[]>
            {
                ["content-key"] = Hex(vector, "contentKey"),
                ["content-iv"] = Hex(vector, "contentIv"),
                ["message-id"] = messageId,
            };
            messenger.RandomSource = (purpose, destination) => random[purpose].CopyTo(destination);
            messenger.EphemeralKeySource = async s => new CryptoKeyPair(
                await crypto.Subtle.ImportKeyAsync(KeyFormat.Raw, Hex(vector, "ephemeralPublicKey"), s.AgreementKeyImport, true, KeyUsages.None),
                await crypto.Subtle.ImportKeyAsync(KeyFormat.Pkcs8, Hex(vector, "ephemeralPrivateKeyPkcs8"), s.AgreementKeyImport, false, KeyUsages.DeriveBits));

            var message = new Raw(
                Hex(vector, "content"),
                [.. vector.GetProperty("attachments").EnumerateArray().Select(a => (ReadOnlyMemory<byte>)Convert.FromHexString(a.GetString()!))]);
            var padding = Enum.Parse<MessagePadding>(vector.GetProperty("padding").GetString()!);
            // A vector that lists the sender last was sealed with IncludeSender.
            string[] recipients = Recipients(vector);
            bool includeSender = recipients[^1] == "sender";
            Check.True(recipients.SkipLast(includeSender ? 1 : 0).All(r => r == "recipient"), $"{name}: recipient list");
            SealedMessage sealedMessage = await messenger.SealAsync(
                message, new RawSerializer(), alice, bob.PublicIdentity,
                new SealOptions { Padding = padding, IncludeSender = includeSender, RecipientHints = vector.GetProperty("recipientHints").GetBoolean() });
            int[] removed = Removed(vector);
            foreach (int index in removed)
            {
                sealedMessage = sealedMessage.WithoutRecipient(index);
            }

            byte[] actual = sealedMessage.Data.ToArray();
            PrivateIdentity opener = removed.Contains(0) ? alice : bob;

            if (suite == CipherSuite.X25519Ed25519)
            {
                // Ed25519 signatures are deterministic, so the whole message matches.
                Check.Bytes(expected, actual, $"{name}: sealed message");
                continue;
            }

            // Web Crypto's ECDSA signatures are randomized: everything but the signature must match.
            Check.Equal(expected.Length, actual.Length, $"{name}: sealed length");
            int envelopeLength = MessageFormat.EnvelopeLength(suite, recipients.Length, recipients.Length - removed.Length, expected[2]);
            Check.Bytes(expected.AsMemory(0, envelopeLength), actual.AsMemory(0, envelopeLength), $"{name}: envelope");
            byte[] expectedInner = (await messenger.DecryptAsync(expected, opener)).Inner;
            byte[] actualInner = (await messenger.DecryptAsync(actual, opener)).Inner;
            Range signature = MessageFormat.SignatureOffset..MessageFormat.RecipientsOffset(suite);
            expectedInner.AsSpan(signature).Clear();
            actualInner.AsSpan(signature).Clear();
            Check.Bytes(expectedInner, actualInner, $"{name}: inner plaintext outside the signature");
            await messenger.OpenAsync(actual, new RawSerializer(), opener, alice.PublicIdentity);
        }
    }

    private async Task Disclosure()
    {
        JsonElement vector = Vectors.GetProperty("disclosure");
        using PrivateIdentity alice = await ImportIdentityAsync(Vectors.GetProperty("sender"));
        using PrivateIdentity bob = await ImportIdentityAsync(Vectors.GetProperty("recipient"));
        using PrivateIdentity moderator = await ImportIdentityAsync(vector.GetProperty("moderator"));
        JsonElement message = Vectors.GetProperty("messages").EnumerateArray()
            .Single(m => m.GetProperty("name").GetString() == vector.GetProperty("message").GetString());
        byte[] sealedMessage = Hex(message, "sealed");
        byte[] expected = Hex(vector, "package");

        // Opening the vector package.
        SecureMessenger messenger = Messenger(vector.GetProperty("disclosedAt").GetInt64());
        OpenedDisclosure<Raw> opened = await messenger.OpenDisclosureAsync(
            expected, new RawSerializer(), moderator, expectedDiscloser: bob.PublicIdentity, expectedSender: alice.PublicIdentity);
        Check.Bytes(Hex(message, "content"), opened.Message.Content, "disclosed content");
        Check.Equal(new Guid(Hex(message, "messageId"), bigEndian: true), opened.MessageId, "message ID");
        Check.Equal(new Guid(Hex(vector, "disclosureId"), bigEndian: true), opened.DisclosureId, "disclosure ID");
        Check.Equal(vector.GetProperty("disclosedAt").GetInt64(), opened.DisclosedAt.ToUnixTimeMilliseconds(), "disclosed at");
        Check.True(opened.RecipientFingerprints.Count == 2
            && opened.RecipientFingerprints[0].Span.SequenceEqual(bob.PublicIdentity.Fingerprint.Span)
            && opened.RecipientFingerprints[1].Span.SequenceEqual(alice.PublicIdentity.Fingerprint.Span), "recipient fingerprints");

        // Disclosing the vector message with the vector's random values and ephemeral key.
        var random = new Dictionary<string, byte[]>
        {
            ["content-key"] = Hex(vector, "contentKey"),
            ["content-iv"] = Hex(vector, "contentIv"),
            ["message-id"] = Hex(vector, "disclosureId"),
        };
        messenger.RandomSource = (purpose, destination) => random[purpose].CopyTo(destination);
        messenger.EphemeralKeySource = async s => new CryptoKeyPair(
            await crypto.Subtle.ImportKeyAsync(KeyFormat.Raw, Hex(vector, "ephemeralPublicKey"), s.AgreementKeyImport, true, KeyUsages.None),
            await crypto.Subtle.ImportKeyAsync(KeyFormat.Pkcs8, Hex(vector, "ephemeralPrivateKeyPkcs8"), s.AgreementKeyImport, false, KeyUsages.DeriveBits));
        SealedDisclosure disclosure = await messenger.DiscloseAsync(sealedMessage, bob, moderator.PublicIdentity);
        byte[] actual = disclosure.Data.ToArray();
        Check.Equal(new Guid(Hex(vector, "disclosureId"), bigEndian: true), disclosure.DisclosureId, "disclosure ID");

        if (suite == CipherSuite.X25519Ed25519)
        {
            Check.Bytes(expected, actual, "package");
            return;
        }

        // Web Crypto's ECDSA signatures are randomized: the original section and the key message's envelope must match.
        (ReadOnlyMemory<byte> expectedKey, ReadOnlyMemory<byte> expectedOriginal) = DisclosureFormat.ParsePackage(expected);
        (ReadOnlyMemory<byte> actualKey, ReadOnlyMemory<byte> actualOriginal) = DisclosureFormat.ParsePackage(actual);
        Check.Bytes(Hex(vector, "original"), actualOriginal, "original");
        Check.Bytes(expectedOriginal, actualOriginal, "original in the package");
        Check.Equal(expected.Length, actual.Length, "package length");
        int envelopeLength = MessageFormat.EnvelopeLength(suite, 1, 1);
        Check.Bytes(expectedKey[..envelopeLength], actualKey[..envelopeLength], "key message envelope");
        await messenger.OpenDisclosureAsync(actual, new RawSerializer(), moderator, expectedDiscloser: bob.PublicIdentity, expectedSender: alice.PublicIdentity);
    }

    private async Task Password()
    {
        JsonElement backup = Vectors.GetProperty("passwordBackup");
        var blob = PasswordProtectedIdentity.FromBase64Url(backup.GetProperty("blob").GetString()!);
        Check.Equal(backup.GetProperty("iterations").GetInt32(), blob.Iterations, "iterations");
        var protector = new IdentityProtector(crypto, new ProtectionTests.MemoryDeviceKeyStore(crypto.Subtle), Options.Create(new IdentityProtectionOptions()));
        using PrivateIdentity alice = await protector.RestoreBackupAsync(blob, backup.GetProperty("password").GetString()!);
        await CheckIsSenderAsync(alice);
        await Check.ThrowsAsync<IncorrectPasswordException>(() => protector.RestoreBackupAsync(blob, "wrong password"));
    }

    private async Task Pin()
    {
        JsonElement pin = Vectors.GetProperty("pinProtected");
        var blob = PinProtectedIdentity.FromBase64Url(pin.GetProperty("blob").GetString()!);
        var deviceKeyId = new Guid(Hex(pin, "deviceKeyId"), bigEndian: true);
        Check.Equal(deviceKeyId, blob.DeviceKeyId, "device key ID");
        var store = new ProtectionTests.MemoryDeviceKeyStore(crypto.Subtle);
        store.Add(deviceKeyId, Hex(pin, "deviceKey"));
        var protector = new IdentityProtector(crypto, store, Options.Create(new IdentityProtectionOptions()));
        using PrivateIdentity alice = await protector.UnlockWithPinAsync(blob, pin.GetProperty("pin").GetString()!);
        await CheckIsSenderAsync(alice);
    }

    /// <summary>Checks that <paramref name="alice"/> holds the vector sender's private keys, by sealing to and from the recipient.</summary>
    private async Task CheckIsSenderAsync(PrivateIdentity alice)
    {
        Check.Equal(Vectors.GetProperty("sender").GetProperty("publicIdentity").GetString(), alice.PublicIdentity.ToString(), "public identity");
        using PrivateIdentity bob = await ImportIdentityAsync(Vectors.GetProperty("recipient"));
        SecureMessenger messenger = Messenger();
        SealedMessage toBob = await messenger.SealAsync(new Raw((byte[])[7], []), new RawSerializer(), alice, bob.PublicIdentity);
        await messenger.OpenAsync(toBob.Data, new RawSerializer(), bob, alice.PublicIdentity);
        SealedMessage toAlice = await messenger.SealAsync(new Raw((byte[])[8], []), new RawSerializer(), bob, alice.PublicIdentity);
        await messenger.OpenAsync(toAlice.Data, new RawSerializer(), alice, bob.PublicIdentity);
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed record Raw(ReadOnlyMemory<byte> Content, ReadOnlyMemory<byte>[] Attachments);

    /// <summary>Writes the content bytes as they are, so sealing reproduces the vectors exactly.</summary>
    private sealed class RawSerializer : IMessageSerializer<Raw>
    {
        public void Serialize(Raw value, IBufferWriter<byte> output, AttachmentCollection attachments)
        {
            output.Write(value.Content.Span);
            foreach (ReadOnlyMemory<byte> attachment in value.Attachments)
            {
                attachments.Add(attachment);
            }
        }

        public Raw Deserialize(ReadOnlySpan<byte> content, AttachmentCollection attachments) =>
            new(content.ToArray(), [.. attachments]);
    }
}
