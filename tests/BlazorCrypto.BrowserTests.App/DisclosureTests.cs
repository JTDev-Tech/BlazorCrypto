using System.Security.Cryptography;
using BlazorCrypto.Messaging;
using BlazorCrypto.Messaging.Internal;
using BlazorCrypto.Messaging.Serialization;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.BrowserTests.App;

/// <summary>Disclosing a sealed message to a third party (design section 6.8), against real Web Crypto.</summary>
internal sealed class DisclosureTests(ICrypto crypto, CipherSuite suite)
{
    private static readonly DateTimeOffset Now = new(2026, 12, 21, 9, 15, 0, TimeSpan.Zero);

    private readonly SecureMessenger messenger = new(crypto, Options.Create(new SecureMessagingOptions { TimeProvider = new FixedTime(Now) }));

    // Alice sends; Bob and Carol receive; Mod is the moderator Bob discloses to; Eve was never a recipient.
    private PrivateIdentity? alice;
    private PrivateIdentity? bob;
    private PrivateIdentity? carol;
    private PrivateIdentity? mod;
    private PrivateIdentity? eve;

    private PrivateIdentity Alice => alice!;

    private PrivateIdentity Bob => bob!;

    private PrivateIdentity Carol => carol!;

    private PrivateIdentity Mod => mod!;

    private PrivateIdentity Eve => eve!;

    public IEnumerable<(string Name, Func<Task> Test)> All()
    {
        yield return ("a genuine disclosure verifies both signatures and names sender, recipients and discloser", Genuine);
        yield return ("expected identities, and an unknown or wrong discloser or sender", Identities);
        yield return ("a JSON photo message: the package's recipients read the attachment", Attachments);
        yield return ("a message with a recipient removed still discloses; a removed recipient can't disclose", AfterRemoval);
        yield return ("a key given by someone who wasn't a recipient is rejected", NotARecipient);
        yield return ("a wrong key, or a key paired with another message, is rejected", WrongKey);
        yield return ("an original changed by the discloser fails the sender's signature", ForgedOriginal);
        yield return ("every changed byte of a package is rejected", Tampering);
        yield return ("packages, key messages and messages aren't mistaken for one another", Confusion);
        yield return ("IncludeSender: the discloser can open their own disclosure", DiscloserCopy);
    }

    private async Task EnsureIdentitiesAsync()
    {
        alice ??= await messenger.CreateIdentityAsync(suite, extractable: false);
        bob ??= await messenger.CreateIdentityAsync(suite, extractable: false);
        carol ??= await messenger.CreateIdentityAsync(suite, extractable: false);
        mod ??= await messenger.CreateIdentityAsync(suite, extractable: false);
        eve ??= await messenger.CreateIdentityAsync(suite, extractable: false);
    }

    private Contacts Everyone => new(Alice, Bob, Carol, Mod, Eve);

    private Task<SealedMessage> SealAsync(string text, PrivateIdentity from, params PrivateIdentity[] to) =>
        messenger.SealAsync(new ChatMessage(text), MessagingJson.Default.ChatMessage, from, [.. to.Select(i => i.PublicIdentity)]);

    private Task<OpenedDisclosure<ChatMessage>> OpenAsync(ReadOnlyMemory<byte> package, PrivateIdentity recipient) =>
        messenger.OpenDisclosureAsync(package, MessagingJson.Default.ChatMessage, recipient, Everyone);

    private static bool SameFingerprints(IReadOnlyList<ReadOnlyMemory<byte>> actual, params PrivateIdentity[] expected) =>
        actual.Count == expected.Length && actual.Zip(expected).All(p => p.First.Span.SequenceEqual(p.Second.PublicIdentity.Fingerprint.Span));

    private async Task Genuine()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("report me", Alice, Bob, Carol);
        SealedDisclosure disclosure = await messenger.DiscloseAsync(sealedMessage.Data, Bob, Mod.PublicIdentity);
        Check.Equal(sealedMessage.MessageId, disclosure.MessageId, "disclosed message ID");
        Check.Equal(suite, disclosure.Suite);

        OpenedDisclosure<ChatMessage> opened = await OpenAsync(disclosure.Data, Mod);
        Check.Equal("report me", opened.Message.Text);
        Check.Equal(Alice.PublicIdentity, opened.Sender, "original sender");
        Check.Equal(Bob.PublicIdentity, opened.Discloser, "discloser");
        Check.True(SameFingerprints(opened.RecipientFingerprints, Bob, Carol), "original recipients");
        Check.Equal(sealedMessage.MessageId, opened.MessageId, "message ID");
        Check.Equal(Now, opened.SentAt, "sent at");
        Check.Equal(disclosure.DisclosureId, opened.DisclosureId, "disclosure ID");
        Check.Equal(Now, opened.DisclosedAt, "disclosed at");

        // Carol can disclose the same message too; the stored message is unchanged by either.
        OpenedDisclosure<ChatMessage> fromCarol = await OpenAsync((await messenger.DiscloseAsync(sealedMessage.Data, Carol, Mod.PublicIdentity)).Data, Mod);
        Check.Equal(Carol.PublicIdentity, fromCarol.Discloser, "Carol as discloser");
        Check.Equal("report me", (await messenger.OpenAsync(sealedMessage.Data, MessagingJson.Default.ChatMessage, Carol, Alice.PublicIdentity)).Message.Text);

        // Only the package's recipients can open it.
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(disclosure.Data, Carol));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(disclosure.Data, Bob));
    }

    private async Task Identities()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("who said it", Alice, Bob);
        ReadOnlyMemory<byte> package = (await messenger.DiscloseAsync(sealedMessage.Data, Bob, [Mod.PublicIdentity, Eve.PublicIdentity])).Data;

        OpenedDisclosure<ChatMessage> opened = await messenger.OpenDisclosureAsync(
            package, MessagingJson.Default.ChatMessage, Eve, expectedDiscloser: Bob.PublicIdentity, expectedSender: Alice.PublicIdentity);
        Check.Equal("who said it", opened.Message.Text);

        await Check.ThrowsAsync<UnknownSenderException>(() => messenger.OpenDisclosureAsync(
            package, MessagingJson.Default.ChatMessage, Mod, expectedDiscloser: Carol.PublicIdentity, expectedSender: Alice.PublicIdentity));
        await Check.ThrowsAsync<UnknownSenderException>(() => messenger.OpenDisclosureAsync(
            package, MessagingJson.Default.ChatMessage, Mod, expectedDiscloser: Bob.PublicIdentity, expectedSender: Carol.PublicIdentity));
        await Check.ThrowsAsync<UnknownSenderException>(() => messenger.OpenDisclosureAsync(package, MessagingJson.Default.ChatMessage, Mod, new Contacts(Alice)));
        await Check.ThrowsAsync<UnknownSenderException>(() => messenger.OpenDisclosureAsync(package, MessagingJson.Default.ChatMessage, Mod, new Contacts(Bob)));
    }

    private async Task Attachments()
    {
        await EnsureIdentitiesAsync();
        byte[] image = new byte[100_000];
        crypto.GetRandomValues(image.AsSpan(0, 65_536));
        crypto.GetRandomValues(image.AsSpan(65_536));
        var photo = new Attachment(image, "image/png", "proof.png");
        SealedMessage sealedMessage = await messenger.SealAsync(new PhotoChat("look", photo), MessagingJson.Default.PhotoChat, Alice, Bob.PublicIdentity);

        SealedDisclosure disclosure = await messenger.DiscloseAsync(sealedMessage.Data, Bob, Mod.PublicIdentity);

        // The original travels once, without the mask and stanza, plus a small key message.
        Check.True(disclosure.Data.Length < sealedMessage.Data.Length + 1_000, $"package size {disclosure.Data.Length} for a {sealedMessage.Data.Length}-byte message");

        OpenedDisclosure<PhotoChat> opened = await messenger.OpenDisclosureAsync(disclosure.Data, MessagingJson.Default.PhotoChat, Mod, Everyone);
        Check.Equal("look", opened.Message.Text);
        Check.Equal("proof.png", opened.Message.Photo?.FileName);
        Check.Bytes(SHA256.HashData(image), SHA256.HashData(opened.Message.Photo!.Data.Span), "photo");
    }

    private async Task AfterRemoval()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("removed later", Alice, Bob, Carol);
        byte[] withoutCarol = SealedMessage.RemoveRecipient(sealedMessage.Data, 1);

        // The disclosed original leaves out the mask and stanzas, so it is the same before and after removal.
        Check.Bytes(MessageFormat.ExtractOriginal(sealedMessage.Data.Span), MessageFormat.ExtractOriginal(withoutCarol), "original");

        OpenedDisclosure<ChatMessage> opened = await OpenAsync((await messenger.DiscloseAsync(withoutCarol, Bob, Mod.PublicIdentity)).Data, Mod);
        Check.Equal("removed later", opened.Message.Text);
        Check.True(SameFingerprints(opened.RecipientFingerprints, Bob, Carol), "the list as sealed");

        await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.DiscloseAsync(withoutCarol, Carol, Mod.PublicIdentity));
    }

    private async Task NotARecipient()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("not for Eve", Alice, Bob);
        await Check.ThrowsAsync<MessageAuthenticationException>(() => messenger.DiscloseAsync(sealedMessage.Data, Eve, Mod.PublicIdentity));

        // Even with the right key (here leaked by Bob), Eve's disclosure fails: she isn't in the signed list.
        byte[] key = await ContentKeyAsync(sealedMessage, Bob);
        byte[] original = MessageFormat.ExtractOriginal(sealedMessage.Data.Span);
        SealedDisclosure fromEve = await messenger.CreateDisclosureAsync(original, key, Eve, [Mod.PublicIdentity], null, sealedMessage.MessageId);
        Exception ex = await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(fromEve.Data, Mod));
        Check.True(ex.Message.Contains("not a recipient", StringComparison.Ordinal), ex.Message);
    }

    private async Task WrongKey()
    {
        await EnsureIdentitiesAsync();
        SealedMessage first = await SealAsync("first", Alice, Bob);
        SealedMessage second = await SealAsync("second", Alice, Bob);
        byte[] firstOriginal = MessageFormat.ExtractOriginal(first.Data.Span);
        byte[] secondOriginal = MessageFormat.ExtractOriginal(second.Data.Span);
        byte[] firstKey = await ContentKeyAsync(first, Bob);

        // A random key.
        byte[] random = new byte[32];
        crypto.GetRandomValues(random);
        SealedDisclosure wrong = await messenger.CreateDisclosureAsync(firstOriginal, random, Bob, [Mod.PublicIdentity], null, first.MessageId);
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(wrong.Data, Mod));

        // The first message's key with the second message, signed for as the second.
        SealedDisclosure mismatched = await messenger.CreateDisclosureAsync(secondOriginal, (byte[])firstKey.Clone(), Bob, [Mod.PublicIdentity], null, second.MessageId);
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(mismatched.Data, Mod));

        // A genuine package for the first message with the second message's original put in its place.
        SealedDisclosure genuine = await messenger.DiscloseAsync(first.Data, Bob, Mod.PublicIdentity);
        (ReadOnlyMemory<byte> keyMessage, _) = DisclosureFormat.ParsePackage(genuine.Data);
        byte[] swapped = DisclosureFormat.BuildPackage(keyMessage.Span, secondOriginal);
        Exception ex = await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(swapped, Mod));
        Check.True(ex.Message.Contains("not the one", StringComparison.Ordinal), ex.Message);
    }

    private async Task ForgedOriginal()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("I never said that", Alice, Bob);

        // Bob knows the content key, so he can encrypt different content under it, but can't re-sign it as Alice.
        SecureMessenger.Decrypted decrypted = await messenger.DecryptAsync(sealedMessage.Data, Bob, keepContentKey: true);
        byte[] inner = decrypted.Inner;
        int body = MessageFormat.InnerFixedLength(suite, 1);
        int at = Array.IndexOf(inner, (byte)'n', body);
        inner[at] = (byte)'N';
        using CryptoKey aes = await crypto.Subtle.ImportKeyAsync(KeyFormat.Raw, decrypted.ContentKey!, NamedAlgorithm.AesGcm, false, KeyUsages.Encrypt);
        byte[] ciphertext = await crypto.Subtle.EncryptAsync(
            new AesGcmParams(decrypted.ContentIv) { AdditionalData = MessageFormat.ContentAad(decrypted.Header, decrypted.ContentIv) }, aes, inner);
        byte[] forged = [.. decrypted.Header, .. decrypted.ContentIv, .. ciphertext];

        SealedDisclosure disclosure = await messenger.CreateDisclosureAsync(forged, decrypted.ContentKey!, Bob, [Mod.PublicIdentity], null, sealedMessage.MessageId);
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(disclosure.Data, Mod));
    }

    private async Task Tampering()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("tamper", Alice, Bob);
        byte[] package = (await messenger.DiscloseAsync(sealedMessage.Data, Bob, Mod.PublicIdentity)).Data.ToArray();
        for (int i = 0; i < package.Length; i++)
        {
            byte[] changed = (byte[])package.Clone();
            changed[i] ^= 0x01;
            await Check.ThrowsAsync<SecureMessagingException>(() => OpenAsync(changed, Mod));
        }

        // Truncated, or with a byte added.
        await Check.ThrowsAsync<SecureMessagingException>(() => OpenAsync(package.AsMemory(0, package.Length - 1), Mod));
        await Check.ThrowsAsync<SecureMessagingException>(() => OpenAsync((byte[])[.. package, 0], Mod));
    }

    private async Task Confusion()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("which is which", Alice, Mod);
        SealedMessage toBob = await SealAsync("x", Alice, Bob);
        ReadOnlyMemory<byte> package = (await messenger.DiscloseAsync(toBob.Data, Bob, Mod.PublicIdentity)).Data;
        (ReadOnlyMemory<byte> keyMessage, _) = DisclosureFormat.ParsePackage(package);

        await Check.ThrowsAsync<MessageFormatException>(() => messenger.OpenDisclosureAsync(sealedMessage.Data, MessagingJson.Default.ChatMessage, Mod, Everyone));
        await Check.ThrowsAsync<MessageFormatException>(() => messenger.OpenAsync(package, MessagingJson.Default.ChatMessage, Mod, Everyone));
        await Check.ThrowsAsync<MessageFormatException>(() => messenger.OpenAsync(keyMessage, MessagingJson.Default.ChatMessage, Mod, Everyone));
        await Check.ThrowsAsync<MessageFormatException>(() => messenger.DiscloseAsync(package, Mod, Eve.PublicIdentity));
    }

    private async Task DiscloserCopy()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("keep a copy", Alice, Bob);
        SealedDisclosure disclosure = await messenger.DiscloseAsync(sealedMessage.Data, Bob, Mod.PublicIdentity, new SealOptions { IncludeSender = true });
        Check.Equal("keep a copy", (await OpenAsync(disclosure.Data, Bob)).Message.Text);
        Check.Equal("keep a copy", (await OpenAsync(disclosure.Data, Mod)).Message.Text);
    }

    private async Task<byte[]> ContentKeyAsync(SealedMessage sealedMessage, PrivateIdentity recipient)
    {
        SecureMessenger.Decrypted decrypted = await messenger.DecryptAsync(sealedMessage.Data, recipient, keepContentKey: true);
        return decrypted.ContentKey!;
    }

    private sealed class Contacts(params PrivateIdentity[] identities) : ISenderResolver
    {
        public ValueTask<PublicIdentity?> ResolveAsync(ReadOnlyMemory<byte> fingerprint) =>
            ValueTask.FromResult(identities.Select(i => i.PublicIdentity).FirstOrDefault(p => p.Fingerprint.Span.SequenceEqual(fingerprint.Span)));
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
