using BlazorCrypto.Messaging;
using BlazorCrypto.Messaging.Internal;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.BrowserTests.App;

/// <summary>Recipient hints (design section 6.2.1), against real Web Crypto.</summary>
internal sealed class HintTests(ICrypto crypto, CipherSuite suite)
{
    private static readonly SealOptions Hinted = new() { RecipientHints = true };

    private readonly SecureMessenger messenger = new(crypto, Options.Create(new SecureMessagingOptions()));

    private PrivateIdentity? alice;
    private PrivateIdentity? bob;
    private PrivateIdentity? carol;
    private PrivateIdentity? eve;

    private PrivateIdentity Alice => alice!;

    private PrivateIdentity Bob => bob!;

    private PrivateIdentity Carol => carol!;

    private PrivateIdentity Eve => eve!;

    private int HeaderLength => MessageFormat.HeaderLength(suite);

    public IEnumerable<(string Name, Func<Task> Test)> All()
    {
        yield return ("every recipient opens a hinted message; it is 4 bytes per recipient larger", RoundTrip);
        yield return ("hints differ per recipient and per message", Unlinkable);
        yield return ("a changed hint stops only its own recipient; a recipient who isn't listed is rejected", ChangedHints);
        yield return ("every changed byte of a hinted message is rejected", Tampering);
        yield return ("setting or clearing the hint flag is rejected", FlagFlip);
        yield return ("removing a recipient drops their hint with their stanza", Removal);
        yield return ("hinted messages disclose, and a disclosure's key message can have hints", Disclosure);
    }

    private async Task EnsureIdentitiesAsync()
    {
        alice ??= await messenger.CreateIdentityAsync(suite, extractable: false);
        bob ??= await messenger.CreateIdentityAsync(suite, extractable: false);
        carol ??= await messenger.CreateIdentityAsync(suite, extractable: false);
        eve ??= await messenger.CreateIdentityAsync(suite, extractable: false);
    }

    private Task<SealedMessage> SealAsync(string text, SealOptions? options, params PrivateIdentity[] to) =>
        messenger.SealAsync(new ChatMessage(text), MessagingJson.Default.ChatMessage, Alice, [.. to.Select(i => i.PublicIdentity)], options);

    private async Task<string> OpenAsync(ReadOnlyMemory<byte> message, PrivateIdentity recipient) =>
        (await messenger.OpenAsync(message, MessagingJson.Default.ChatMessage, recipient, Alice.PublicIdentity)).Message.Text;

    private static byte[] Hint(ReadOnlyMemory<byte> message, int position)
    {
        Envelope envelope = MessageFormat.ParseEnvelope(message.Span);
        return message.Slice(envelope.StanzaOffset(position), MessageFormat.HintLength).ToArray();
    }

    private async Task RoundTrip()
    {
        await EnsureIdentitiesAsync();
        SealedMessage plain = await SealAsync("hello", null, Bob, Carol);
        SealedMessage hinted = await SealAsync("hello", new SealOptions { RecipientHints = true, IncludeSender = true }, Bob, Carol);
        SealedMessage plainWithSender = await SealAsync("hello", new SealOptions { IncludeSender = true }, Bob, Carol);

        Check.Equal(MessageFormat.HintsFlag, hinted.Data.Span[2], "flags");
        Check.Equal(MessageFormat.NoFlags, plain.Data.Span[2], "flags without hints");
        Check.Equal(plainWithSender.Data.Length + (3 * MessageFormat.HintLength), hinted.Data.Length, "size");
        Check.True(MessageFormat.ParseEnvelope(hinted.Data.Span).HasHints, "parsed");
        foreach (PrivateIdentity recipient in new[] { Bob, Carol, Alice })
        {
            Check.Equal("hello", await OpenAsync(hinted.Data, recipient));
        }

        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(hinted.Data, Eve));

        // Hints change nothing for messages sealed without them.
        Check.Equal("hello", await OpenAsync(plain.Data, Carol));
    }

    private async Task Unlinkable()
    {
        await EnsureIdentitiesAsync();
        SealedMessage first = await SealAsync("one", Hinted, Bob, Carol);
        SealedMessage second = await SealAsync("two", Hinted, Bob, Carol);
        Check.True(!Hint(first.Data, 0).AsSpan().SequenceEqual(Hint(first.Data, 1)), "Bob's and Carol's hints in one message");
        Check.True(!Hint(first.Data, 0).AsSpan().SequenceEqual(Hint(second.Data, 0)), "Bob's hints in two messages");
    }

    private async Task ChangedHints()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("hints", Hinted, Bob, Carol);
        Envelope envelope = MessageFormat.ParseEnvelope(sealedMessage.Data.Span);

        // Carol's hint changed: Bob still opens it, Carol finds no matching stanza.
        byte[] carolChanged = sealedMessage.Data.ToArray();
        carolChanged[envelope.StanzaOffset(1)] ^= 0x01;
        Check.Equal("hints", await OpenAsync(carolChanged, Bob));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(carolChanged, Carol));

        // The hints swapped: neither finds their own stanza under their hint.
        byte[] swapped = sealedMessage.Data.ToArray();
        Hint(sealedMessage.Data, 1).CopyTo(swapped, envelope.StanzaOffset(0));
        Hint(sealedMessage.Data, 0).CopyTo(swapped, envelope.StanzaOffset(1));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(swapped, Bob));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(swapped, Carol));
    }

    private async Task Tampering()
    {
        await EnsureIdentitiesAsync();
        byte[] message = (await SealAsync("tamper", Hinted, Bob)).Data.ToArray();
        for (int i = 0; i < message.Length; i++)
        {
            byte[] changed = (byte[])message.Clone();
            changed[i] ^= 0x01;
            await Check.ThrowsAsync<SecureMessagingException>(() => OpenAsync(changed, Bob));
        }
    }

    private async Task FlagFlip()
    {
        await EnsureIdentitiesAsync();
        byte[] plain = (await SealAsync("flag", null, Bob)).Data.ToArray();
        byte[] hinted = (await SealAsync("flag", Hinted, Bob)).Data.ToArray();
        plain[2] = MessageFormat.HintsFlag;
        hinted[2] = MessageFormat.NoFlags;
        await Check.ThrowsAsync<SecureMessagingException>(() => OpenAsync(plain, Bob));
        await Check.ThrowsAsync<SecureMessagingException>(() => OpenAsync(hinted, Bob));
    }

    private async Task Removal()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("remove", Hinted, Bob, Carol, Eve);
        byte[] withoutCarol = SealedMessage.RemoveRecipient(sealedMessage.Data, 1);
        Check.Equal(sealedMessage.Data.Length - MessageFormat.StanzaSize(MessageFormat.HintsFlag), withoutCarol.Length, "size");
        Check.Bytes(Hint(sealedMessage.Data, 2), Hint(withoutCarol, 1), "Eve's hint moves up");
        Check.Equal("remove", await OpenAsync(withoutCarol, Bob));
        Check.Equal("remove", await OpenAsync(withoutCarol, Eve));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(withoutCarol, Carol));

        byte[] withoutEve = await messenger.RemoveRecipientAsync(withoutCarol, Bob, Eve.PublicIdentity.Fingerprint);
        Check.True(SealedMessage.GetRecipientPresence(withoutEve).SequenceEqual([true, false, false]), "presence");
        Check.Equal("remove", await OpenAsync(withoutEve, Bob));
        await Check.ThrowsAsync<MessageAuthenticationException>(() => OpenAsync(withoutEve, Eve));
    }

    private async Task Disclosure()
    {
        await EnsureIdentitiesAsync();
        SealedMessage sealedMessage = await SealAsync("report", Hinted, Bob, Carol);
        SealedDisclosure disclosure = await messenger.DiscloseAsync(sealedMessage.Data, Carol, Eve.PublicIdentity, Hinted);
        (ReadOnlyMemory<byte> keyMessage, ReadOnlyMemory<byte> original) = DisclosureFormat.ParsePackage(disclosure.Data);
        Check.Equal((byte)(MessageFormat.HintsFlag | MessageFormat.DisclosureFlag), keyMessage.Span[2], "key message flags");
        Check.Equal(MessageFormat.HintsFlag, original.Span[2], "original flags");
        Check.Equal(HeaderLength + MessageFormat.IvLength, original.Length - (sealedMessage.Data.Length - MessageFormat.ParseEnvelope(sealedMessage.Data.Span).Length), "original leaves out hints and stanzas");

        OpenedDisclosure<ChatMessage> opened = await messenger.OpenDisclosureAsync(
            disclosure.Data, MessagingJson.Default.ChatMessage, Eve, expectedDiscloser: Carol.PublicIdentity, expectedSender: Alice.PublicIdentity);
        Check.Equal("report", opened.Message.Text);
    }
}
