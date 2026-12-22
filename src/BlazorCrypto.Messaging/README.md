# BlazorCrypto.Messaging

End-to-end encrypted messages in Blazor WebAssembly, between two parties or a small group, built on
[BlazorCrypto](https://www.nuget.org/packages/BlazorCrypto) and the browser's Web Crypto API. Messages are your own
C# objects, from a line of text to a full-size photo (up to 20 MiB by default). The server that carries them can't
read or change them.

- **Sealed messages:** each message is encrypted with a fresh ephemeral key and signed by the sender. No session
  state, so messages can arrive in any order over any channel.
- **One or more recipients:** seal a message to up to 64 recipients; the content is encrypted once, so a photo
  isn't copied per recipient. `IncludeSender` lets the sender open their own messages on their other devices.
- **Your types:** `SealAsync<T>` / `OpenAsync<T>` take any object. The default serializer is System.Text.Json
  with source generation; an `Attachment` property (an image, a file) travels as raw bytes, not base64.
- **Two cipher suites:** X25519 + Ed25519 (`CipherSuite.X25519Ed25519`), and ECDH + ECDSA on P-256
  (`CipherSuite.P256`) for browsers without the newer curves.
- **Keys that stay put:** identities are browser `CryptoKey`s. They can be kept on the device behind a PIN and a
  non-extractable device key in IndexedDB, and backed up to your server behind a password, so a user can sign in
  on another device.

**Pre-release:** the message format may still change between versions. Messages sealed with 0.2.0 can't be opened
from 0.3.0 on, because 0.3.0 changed the format so recipients can be removed.

Only works in Blazor WebAssembly. The full design, threat model and wire format are in
[docs/messaging-design.md](https://github.com/JTDev-Tech/BlazorCrypto/blob/main/docs/messaging-design.md).

## Set up

```csharp
// Program.cs
builder.Services.AddWebCrypto();
builder.Services.AddSecureMessaging();   // ISecureMessenger, IIdentityProtector and its IndexedDB device key store
await Crypto.InitializeAsync();
```

## Send and receive

```csharp
public sealed record ChatMessage(string Text, Attachment? Photo);

[JsonSerializable(typeof(ChatMessage))]
internal sealed partial class ChatJson : JsonSerializerContext;
```

```csharp
@inject ISecureMessenger Messenger

// A new user: pick the best suite this browser supports and create an identity.
CipherSuite suite = await CipherSuite.X25519Ed25519.IsSupportedAsync(Crypto.Subtle) ? CipherSuite.X25519Ed25519 : CipherSuite.P256;
using PrivateIdentity me = await Messenger.CreateIdentityAsync(suite, extractable: true);
string myCard = me.PublicIdentity.ToString();   // share this; others use PublicIdentity.Parse(myCard)

// Seal to a contact, then send sealed.Data through your server.
var photo = new Attachment(imageBytes, "image/jpeg", "cat.jpg");
SealedMessage sealedMessage = await Messenger.SealAsync(new ChatMessage("Look!", photo), ChatJson.Default.ChatMessage, me, contact);

// Several recipients, and a copy the sender can open on any of their devices.
SealedMessage toGroup = await Messenger.SealAsync(
    new ChatMessage("Hi all", null), ChatJson.Default.ChatMessage, me, [alice, bob], new SealOptions { IncludeSender = true });

// On the other side: decrypt, check the signature, then deserialize.
OpenedMessage<ChatMessage> opened = await Messenger.OpenAsync(bytes, ChatJson.Default.ChatMessage, me, expectedSender: contact);
```

`opened.RecipientFingerprints` lists everyone the sender sealed the message to; each recipient can see it.
For messages to many recipients, or apps where a user has several identities, `SealOptions { RecipientHints = true }`
adds a 4-byte hint per recipient so opening goes straight to the right wrapped key instead of trying each one. Only
the recipient can compute their hint.
`OpenAsync` also takes an `ISenderResolver`, usually your contact list, when the sender isn't known in advance.
Failures throw `SecureMessagingException` subclasses: `MessageAuthenticationException` for a changed or
wrongly addressed message, `UnknownSenderException`, `MessageFormatException` and `UnsupportedSuiteException`.

To check they have each other's real keys, two users compare `SafetyNumber.Compute(a, b)` (60 digits) out of band,
for example in person or on a call.

## Remove a recipient

A message sealed to several recipients can lose one of them later, for example to hide it from one person while the
others keep it, or to drop copies an identity can no longer open after its owner resets their keys. The result still
opens, with a valid signature, for everyone else.

```csharp
// No keys needed (a server can do it): the position in the list it was sealed to, the sender last with IncludeSender.
byte[] withoutBob = SealedMessage.RemoveRecipient(storedBytes, index: 1);
IReadOnlyList<bool> stillThere = SealedMessage.GetRecipientPresence(withoutBob);   // [true, false, true]

// Or by fingerprint, with the identity of anyone who can still open it.
byte[] hidden = await Messenger.RemoveRecipientAsync(storedBytes, me, me.PublicIdentity.Fingerprint);
```

This deletes data rather than revoking access: someone who kept the earlier bytes or the content can still read it.

## Show a message to a third party

A recipient can disclose a message they received, for example to report it to a moderator, so the moderator can
check who sent it, to whom, and that the content is unchanged. Only that one message's key is handed over, sealed to
the moderator and signed by the discloser; the discloser's private keys stay private.

```csharp
SealedDisclosure report = await Messenger.DiscloseAsync(storedBytes, me, moderator);

// The moderator checks the discloser's and the original sender's signatures.
OpenedDisclosure<ChatMessage> shown = await Messenger.OpenDisclosureAsync(
    report.Data, ChatJson.Default.ChatMessage, moderatorIdentity, contacts);
// shown.Message, shown.Sender, shown.RecipientFingerprints, shown.Discloser, shown.DisclosedAt
```

The whole message is revealed, attachments included, along with everyone it was sent to. A disclosure proves the
sender signed the content; that can't be taken back. Only the message's recipients can disclose it.

## Keep identities between visits

```csharp
@inject IIdentityProtector Protector

// On this device: wrapped with a PIN and a non-extractable device key in IndexedDB.
PinProtectedIdentity onDevice = await Protector.ProtectWithPinAsync(me, pin);
string stored = onDevice.ToBase64Url();            // keep it anywhere, e.g. local storage
using PrivateIdentity unlocked = await Protector.UnlockWithPinAsync(PinProtectedIdentity.FromBase64Url(stored), pin);

// For other devices: wrapped with a password, for your server to store.
PasswordProtectedIdentity backup = await Protector.CreateBackupAsync(me, backupPassword);
using PrivateIdentity restored = await Protector.RestoreBackupAsync(backup, backupPassword, extractable: true);
```

- Wrapping needs an extractable identity: create it with `extractable: true`, protect it, then use the
  non-extractable identity `UnlockWithPinAsync` returns.
- After `MaxPinAttempts` wrong PINs (10 by default) the device key is deleted and the user restores from the backup.
- **Never let your server see the backup password.** If it's the login password, or the server receives it, the
  server can unwrap the keys. Use a separate passphrase, or derive the login secret separately.

## Rotate an identity

An identity created rotatable commits to its next keys, so contacts can follow it to them without comparing safety
numbers again. The choice is fixed when the identity is created and is part of its fingerprint.

```csharp
using PrivateIdentity me = await Messenger.CreateIdentityAsync(CipherSuite.X25519Ed25519, extractable: true, rotatable: true);
PasswordProtectedIdentity backup = await Protector.CreateBackupAsync(me, backupPassword);   // the only copy of the next keys

// Later, for example after a device was lost: restore the backup, rotate, and send the statement to every contact.
using PrivateIdentity restored = await Protector.RestoreBackupAsync(backup, backupPassword, extractable: true);
IdentityRotation rotation = await Messenger.RotateAsync(restored);
using PrivateIdentity next = rotation.NewIdentity;          // protect with a PIN and back up again, replacing the old blobs
string statement = rotation.Statement.ToBase64Url();

// A contact follows the statements from the identity it trusts.
RotationResult latest = await Messenger.FollowRotationsAsync(trustedIdentity, statements);
// latest.Current (seal to this), latest.IsRevoked, latest.Previous (keep: old messages are signed by them)
```

- The next keys are only in the password backup, never in the PIN blob, so a stolen device can't rotate or revoke the
  identity. Someone with the backup **and** its password can.
- Identities created without `rotatable: true` can't be rotated, only revoked with `RevokeAsync`.
- Two valid statements that disagree throw `RotationConflictException`: ask the users to compare safety numbers.
- Rotation doesn't re-encrypt anything: keep the old private identity to open messages sealed to it.

## Limits

- Whoever gets a recipient's private key can open every message ever sent to it (no forward secrecy for the
  recipient). Replays aren't detected: deduplicate on `MessageId`. Signatures are not deniable.
- Who talks to whom, and roughly how much, is visible to the server. `SealOptions { Padding = MessagePadding.Padme }`
  hides exact sizes.
- Browser support: X25519/Ed25519 need Chrome 137+, Firefox 130+ or Safari 17+; P-256 works everywhere Blazor
  WebAssembly runs.

## License

MIT.
