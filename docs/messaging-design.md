# BlazorCrypto.Messaging: design

Status: **implemented**. All milestones (section 12) are done in
[`src/BlazorCrypto.Messaging`](../src/BlazorCrypto.Messaging), which ships as the `BlazorCrypto.Messaging` NuGet
package with BlazorCrypto's version. Fixed test vectors are in [`test-vectors`](test-vectors).

## 1. Goal

Let two parties exchange end-to-end encrypted messages from Blazor WebAssembly. A message is any C# object
(`SealAsync<T>` / `OpenAsync<T>`). It can be anything from a line of text to an object carrying a full-size image.
The server, or any other channel in between, only ever sees opaque bytes.

The library builds on [BlazorCrypto](../README.md) and uses only the browser's Web Crypto API for cryptography.
It never transports anything: sending, storing and routing the sealed bytes is the app's job.

### Decisions taken

| Topic | Decision |
| --- | --- |
| Security model | **Sealed messages**: every message is self-contained, with a fresh ephemeral key and the sender's signature. No session state. |
| Serialization | **Pluggable** `IMessageSerializer<T>`. The default is System.Text.Json with source generation (`JsonTypeInfo<T>`, trim/AOT safe). Binary content travels as raw bytes in an attachment section, not as base64. |
| Algorithms | **Versioned cipher suites**, with the suite ID in every message. Suite 1 is X25519 + Ed25519; suite 2 is P-256 ECDH + ECDSA. |
| Size | **One-shot** AES-GCM over the whole message, capped at **20 MiB** by default (configurable). |
| Key storage | Keys leave the browser only **wrapped**: with a **PIN plus a non-extractable device key** (IndexedDB) for the copy kept on the device, and with the user's **password** for the backup the app stores on its server, so the user can sign in on other devices. The app stores both blobs. See section 5. |
| Trust | The **app** distributes public identities. The library gives **fingerprints** and two-party **safety numbers** for out-of-band checks. |
| Location | `src/BlazorCrypto.Messaging` in this repository, released as its own NuGet package alongside BlazorCrypto. |

## 2. Threat model

**Protects against** anyone who can read, change, drop, reorder or inject the sealed bytes in transit or at rest,
including the server that relays them:

- **Confidentiality** of the content and attachments.
- **Integrity**: any change to a sealed message is detected.
- **Sender authentication**: the recipient learns which identity sent the message.
- **Recipient binding**: a message signed for Bob can't be re-encrypted and forwarded to Carol as if it had been sent to her.
- **Hidden sender**: the sender's identity is inside the encryption, so the relay can't read it from the message.
- **Sender-side forward secrecy**: the ephemeral private key is discarded after sealing, so a later leak of
  the sender's keys doesn't expose messages they sent.

**Does not protect against** (non-goals, documented for users):

- **Recipient key compromise.** Whoever gets the recipient's agreement private key can open every message ever
  sealed to it. Ratcheting sessions (Double Ratchet) would fix this, but they need per-conversation state and were
  ruled out. The wire format's version byte leaves room to add them later.
- **Replays.** A message can be delivered twice. Each message carries a random `MessageId` and the sender's
  timestamp, and both are signed; deduplicating is up to the app.
- **Metadata.** Who talks to whom, when, and roughly how much. Optional padding (section 6.5) hides exact sizes.
- **Deniability.** Signatures are non-repudiable: the recipient can prove to a third party that the sender signed the message.
- **A compromised endpoint**, such as XSS, a malicious browser extension or a tampered app bundle. A web app can't defend against code running in its own origin.
- **A server that learns the backup password.** It could unwrap the backup. Keeping the backup password away from
  the server is the app's job (section 5.3).
- **A full copy of the browser profile.** It may hold the device key, leaving only the PIN to brute-force (section 5.2).
- **Key distribution.** If the app hands the user the wrong public key, the library can't know. That's what safety numbers are for.

## 3. Cipher suites

| ID | Name | Agreement | Signature | KDF | AEAD | Browser support |
| --- | --- | --- | --- | --- | --- | --- |
| `0x01` | `X25519Ed25519` (default) | X25519 | Ed25519 | HKDF-SHA-256 | AES-256-GCM | Chrome/Edge 137+, Firefox 130+, Safari 17+ |
| `0x02` | `P256` | ECDH P-256 | ECDSA P-256 / SHA-256 | HKDF-SHA-256 | AES-256-GCM | All browsers that run Blazor WebAssembly |

- An identity belongs to exactly one suite. Sealing needs the sender and the recipient to use the **same** suite,
  otherwise it throws `UnsupportedSuiteException`. An app that wants a fallback gives each user an identity in each suite and picks the suite both
  sides have. `suite.IsSupportedAsync(subtle)` tells whether the current browser can use a suite.
- Suite IDs are never reused. A new suite gets a new ID. A new message layout changes the version byte instead.
- Public key sizes: X25519 and Ed25519 are 32 bytes raw; P-256 is 65 bytes raw, uncompressed (`0x04 || x || y`).
  Signatures are 64 bytes in both suites (Web Crypto's ECDSA output is `r || s`).

## 4. Identities

A **private identity** (`PrivateIdentity`) is two key pairs of one suite: a *signing* key pair and an *agreement*
key pair. Two pairs are needed because Web Crypto does not allow one key to be used for both signing and key agreement.

A **public identity** (`PublicIdentity`) is the suite plus the two raw public keys. It is plain data, not a browser key:
it can be serialized, compared and fingerprinted synchronously. CryptoKeys are imported from it, and cached, when it's first used.

### Encoding

```
PublicIdentity  = version (1, = 0x01) || suite (1) || signing public key || agreement public key
```

`ToString()` and `Parse()` use base64url of that, which fits in a URL or a QR code.
For suite 1 the encoding is 66 bytes, or 88 base64url characters.

### Fingerprint and safety number

- **Fingerprint**: `SHA-256("BlazorCrypto.Messaging/v1/fingerprint" || PublicIdentity encoding)`, 32 bytes.
  Used inside messages to name the sender, and as the key for `ISenderResolver` lookups.
- **Safety number** for parties A and B: put the two fingerprints in lexicographic order and compute
  `SHA-512("BlazorCrypto.Messaging/v1/safety-number" || first || second)`. The result is shown as 60 decimal digits in
  12 groups of 5: group *i* is bytes `5i .. 5i+4` of the hash read as a big-endian integer, modulo 100000. Both users see the same number, and compare it in person or over a trusted channel.

## 5. Protecting identities and using them on several devices

A new user generates an identity once. After that the private keys never leave the browser unwrapped: the library
only ever hands the app **wrapped** blobs. There are two kinds, for two purposes:

| Blob | Wrapped with | Stored | Used for |
| --- | --- | --- | --- |
| `PinProtectedIdentity` | The user's **PIN** *and* a **device key** | On this device, by the app (`IIdentityStore`) | Unlocking quickly each session |
| `PasswordProtectedIdentity` | The user's **password** | On the server, by the app | Restoring the identity on another device |

Restoring the identity on a new device lets the user open every message ever sealed to it, as long as the app has
kept those messages (on its server, for example). Messages the user *sent* are sealed to the recipient only, so they
can't be read on another device; that was ruled out of scope.

### 5.1 Flows

```csharp
// New user, first device
using PrivateIdentity me = await messenger.CreateIdentityAsync(CipherSuite.X25519Ed25519, extractable: true);
PinProtectedIdentity local = await protector.ProtectWithPinAsync(me, pin);
PasswordProtectedIdentity backup = await protector.CreateBackupAsync(me, password);
await identityStore.SaveAsync("me", local);          // app's storage on this device
await api.UploadBackupAsync(backup.ToBytes());       // app's server

// Returning user, same device
PinProtectedIdentity local = (await identityStore.LoadAsync("me"))!;
using PrivateIdentity me = await protector.UnlockWithPinAsync(local, pin);

// Same user, new device
var backup = PasswordProtectedIdentity.FromBytes(await api.DownloadBackupAsync());
using PrivateIdentity me = await protector.RestoreBackupAsync(backup, password, extractable: true);
await identityStore.SaveAsync("me", await protector.ProtectWithPinAsync(me, newPin));  // PIN for this device
```

- Wrapping uses Web Crypto `wrapKey`, which only accepts **extractable** keys. An identity therefore has to be
  created, restored or unlocked with `extractable: true` to make a new blob from it. After that, unlock it
  non-extractable for everyday use (`UnlockWithPinAsync`'s default).
- **Changing the PIN**: unlock with `extractable: true` and protect again with the new PIN. Every
  `ProtectWithPinAsync` call creates a new device key, so then call `ForgetDeviceAsync` on the old blob.
  **Changing the password**: restore the backup with the old password, create a new backup, upload it.
- Each device has its own device key and its own PIN blob. All devices share one server backup.
- The private keys go from the browser's key store into wrapped form inside `wrapKey` / `unwrapKey`, so they never appear as bytes in .NET or JavaScript memory.

### 5.2 PIN protection on the device

A PIN is far too small to protect keys on its own: a 6-digit PIN has a million values, and a copied blob can be
attacked offline with no limit on guesses. So the PIN blob has two layers:

1. **Inner layer: PIN.** `KEK = PBKDF2-SHA-256(PIN, random 16-byte salt, 600,000 iterations)`. Each private key is
   wrapped with `wrapKey("pkcs8", key, KEK, AES-GCM)`, with a random IV and the header plus the key's role
   (`"signing"` / `"agreement"`) as associated data.
2. **Outer layer: device key.** The inner result is encrypted with AES-256-GCM under a **device key**: a random
   AES key generated with `extractable: false` and kept in **IndexedDB**. IndexedDB can store a `CryptoKey` object
   itself, so the key bytes can't be read even by the page's own scripts. Only the browser can use the key.

A blob copied off the device (from an app backup, a sync service, a leaked server) is useless without the device
key, which never leaves the browser profile.

**Attempt limit.** The library counts wrong PINs next to the device key. After `MaxPinAttempts` (default 10) it
deletes the device key, which makes that device's PIN blob permanently unusable. The user then restores from the
server backup with their password. This stops guessing through the app's UI. It can't stop malicious code already
running in the app's origin, which could reset the counter.

**What it does not protect against.** Someone with a full copy of the browser profile from disk may be able to
recover the device key, depending on the browser and OS. They can then brute-force the PIN offline: a 6-digit PIN
falls in minutes on one GPU, even at 600,000 iterations. The docs will recommend 6+ digits, or a longer passcode,
and say plainly that the PIN guards the device copy against casual access, not against a compromised device.

**Device key storage.** `IDeviceKeyStore` abstracts it (an app can register its own before `AddSecureMessaging`); the library ships `IndexedDbDeviceKeyStore`, its default.
That needs a small JS module in the package (IndexedDB has no .NET API), so `BlazorCrypto.Messaging` becomes a
Razor class library like BlazorCrypto. Database `BlazorCrypto.Messaging`, object store `deviceKeys`, one record per
device key ID: `{ key: CryptoKey, failedAttempts: number }`. The PIN blob stores the device key ID, so one device can
hold several identities.

### 5.3 Password backup for the server

`KEK = PBKDF2-SHA-256(password, random 16-byte salt, iterations)`, then each private key is wrapped with
`wrapKey("pkcs8", key, KEK, AES-GCM)` as in 5.2. No device key is involved, so any device can restore it with the
password alone.

- The iteration count (default 600,000, OWASP's figure for PBKDF2-SHA-256) and salt are stored in the blob, so the
  default can be raised later without breaking old backups. Web Crypto has no memory-hard KDF such as Argon2, so
  the password's strength is what protects the backup against a leaked server database.
- The blob's public identity is readable without the password, so the app can show or check whose backup it is.

> **The app must make sure the server never learns this password.** The server stores the backup. If it also
> receives the password, for example because the user logs in with the same password, the server (or whoever
> breaches it) can unwrap the user's keys, and end-to-end encryption is gone. Either use a separate backup
> passphrase, or have the client derive two independent values from the login password and send the server only
> the login one (a different salt or an HKDF label for each, or a protocol such as OPAQUE). The library takes
> the password it is given and does not check this; the README will say so prominently.

### 5.4 Formats

All integers are big-endian. Both blobs start with the public identity, so they can be checked before unwrapping.

```
PinProtectedIdentity      = version (1, = 0x01) || kind (1, = 0x01)
                         || public identity length (2) || public identity
                         || device key ID (16) || PBKDF2 iterations (4) || salt (16)
                         || outer IV (12) || AES-GCM(device key, outer IV, aad = everything before the IV, plaintext = inner)
inner                     = wrapped signing key || wrapped agreement key
wrapped key               = IV (12) || length (2) || wrapKey output

PasswordProtectedIdentity = version (1, = 0x01) || kind (1, = 0x02)
                         || public identity length (2) || public identity
                         || KDF (1, = 0x01 PBKDF2-SHA-256) || iterations (4) || salt (16)
                         || wrapped signing key || wrapped agreement key
```

Each `wrapKey` call uses AES-GCM with associated data = the blob's header up to the wrapped keys, followed by the
key's role. Changing any header byte, including the public identity or the iteration count, or swapping the two
wrapped keys, makes unwrapping fail. The unwrapped keys are imported with their suite's algorithms and the
usages they need (`sign`, `deriveBits`), and can't be used for anything else.

**Iteration bounds.** The iteration count is read from the blob *before* anything is authenticated: AES-GCM can
only reject a changed count once PBKDF2 has already run. A tampered blob (a modified server backup, say) could
otherwise ask for 2³¹ iterations and keep the browser busy for a long time before failing. So decoding a blob
rejects any count outside **100,000 to 10,000,000** with `MessageFormatException`, before PBKDF2 runs. The
`PinIterations` and `PasswordIterations` options must lie in the same range, which is checked when the options
are validated. Raising the upper bound later is a library change, so old blobs stay readable.

### 5.5 API

| Member of `IIdentityProtector` | |
| --- | --- |
| `ProtectWithPinAsync(identity, pin)` → `PinProtectedIdentity` | Creates a new device key and wraps the identity with PIN + device key. |
| `UnlockWithPinAsync(blob, pin, extractable = false)` → `PrivateIdentity` | Unwraps; counts failures; deletes the device key after `MaxPinAttempts`. |
| `CreateBackupAsync(identity, password)` → `PasswordProtectedIdentity` | Wraps the identity with the password, for the server. |
| `RestoreBackupAsync(blob, password, extractable = false)` → `PrivateIdentity` | Unwraps a backup on any device. |
| `ForgetDeviceAsync(blob)` | Deletes the blob's device key, for example on sign-out. |

`PinProtectedIdentity` and `PasswordProtectedIdentity` expose `PublicIdentity`, `ToBytes()` / `FromBytes()` and
`ToBase64Url()` / `FromBase64Url()`. `IdentityProtectionOptions` holds `MaxPinAttempts` (10), `MinPinLength` (6),
`PinIterations` (600,000) and `PasswordIterations` (600,000); both iteration options must be within the bounds above.

There is no API to export an identity's private keys unwrapped. `IIdentityStore` stores `PinProtectedIdentity` blobs.

## 6. Message format

All integers are big-endian. `||` is concatenation.

### 6.1 Outer message (what the app stores and sends)

```
SealedMessage = header || AES-256-GCM(key, iv, aad = header, plaintext = inner)   (16-byte tag at the end)

header        = version (1, = 0x01) || suite (1) || flags (1, = 0x00) || ephemeral agreement public key (32 | 65)
```

The header is authenticated as AES-GCM associated data, so changing the version, suite, flags or ephemeral key
makes decryption fail. Non-zero flags are rejected in v1; they are reserved for later options.

### 6.2 Key derivation

```
shared  = ECDH / X25519 (ephemeral private key, recipient agreement public key)     [deriveBits, full length]
okm     = HKDF-SHA-256(ikm  = shared,
                       salt = ephemeral public key || recipient agreement public key,
                       info = "BlazorCrypto.Messaging/v1/seal" || suite, length = 44 bytes)
key, iv = okm[0..32], okm[32..44]
```

Every message has a fresh ephemeral key, so each AES key is used exactly once and the derived IV is safe. The AES
key is imported non-extractable, and the ephemeral key pair is discarded right after sealing.

### 6.3 Inner plaintext (only the recipient sees this)

```
inner      = message id (16, random) || sent at (8, Unix time in ms, from TimeProvider)
          || sender fingerprint (32) || signature (64)
          || body || padding (zero bytes)
body       = content length (4) || content || attachment count (2) || { attachment length (4) || attachment bytes }*
```

`content` is what `IMessageSerializer<T>` produced. Attachment metadata (file name, media type) lives in the content.
The attachment section holds only the raw bytes. A parser reads `body` exactly; whatever follows must be zero bytes
(padding), or the message is rejected.

### 6.4 Signature

```
signed   = "BlazorCrypto.Messaging/v1/sign" || header || recipient fingerprint || sender fingerprint
        || message id || sent at || SHA-256(body)
signature = Sign(sender signing private key, signed)       [Ed25519, or ECDSA P-256 with SHA-256]
```

- Covering the **header** binds the signature to this ephemeral key and suite.
- Covering the **recipient fingerprint** stops a recipient from re-sealing a signed message to someone else.
- `SHA-256(body)` is computed with `SubtleCrypto.digest`, so a 20 MB body isn't passed to the signing function a second time.
- Opening a message decrypts it, finds the sender identity from its fingerprint (`ISenderResolver`, or an
  `expectedSender` argument), checks that the sender's suite matches, then verifies the signature. Only after that is
  the content deserialized, so the serializer never sees unauthenticated input.

### 6.5 Padding (optional)

`SealOptions.Padding = MessagePadding.Padme` pads `inner` to the [Padmé](https://lbarman.ch/blog/padme/) length,
so the size leaks at most about 12% more information than the size bucket. The default is `None`. Text messages
are small, so the cost of padding is negligible for them. Images already vary widely in size.

### 6.6 Overhead

For suite 1, a message is 35 bytes of header + 120 bytes of fixed inner fields + 6 bytes of body framing + 16 bytes
of tag = **177 bytes** more than the serialized content, plus 4 bytes per attachment. A short text message is
about 200 bytes before base64. Suite 2's ephemeral key is 65 bytes, so its header is 68 bytes and the overhead is
**210 bytes**; its signatures are 64 bytes too (IEEE P1363 `r || s`, as Web Crypto produces them).

## 7. Serialization and attachments

```csharp
public interface IMessageSerializer<T>
{
    void Serialize(T value, IBufferWriter<byte> output, AttachmentCollection attachments);
    T Deserialize(ReadOnlySpan<byte> content, AttachmentCollection attachments);
}
```

- **`JsonMessageSerializer<T>`** (the default) wraps a `JsonTypeInfo<T>` from the app's `JsonSerializerContext`, so
  serialization is source-generated and trim/AOT safe. `SealAsync` and `OpenAsync` also have overloads that take a `JsonTypeInfo<T>` directly.
- **`Attachment`** is a type an app puts in its message objects (`Attachment Photo { get; init; }`). It holds the bytes,
  plus an optional media type and file name. With JSON, a converter writes it as
  `{"$attachment": 0, "mediaType": "image/jpeg", "fileName": "cat.jpg"}`. The bytes go into the attachment
  section, so a 10 MB photo is 10 MB, not 13.3 MB of base64. The converter reaches the current `AttachmentCollection`
  through an internal ambient context set for the duration of the (synchronous) serializer call, so an `Attachment`
  serialized outside a message throws `InvalidOperationException`. When reading, a missing, duplicate or out-of-range
  index is a `JsonException`, and unknown properties are skipped so later versions can add some. An opened
  attachment's bytes point into the decrypted message; nothing is copied.
- A custom serializer (MessagePack, protobuf, …) implements the interface and calls `attachments.Add` / `attachments[i]` itself.
- Compression is a **non-goal**. Images are already compressed, and compressing before encrypting can leak content through the message size.

## 8. Public API (skeleton)

```csharp
// Program.cs
builder.Services.AddWebCrypto();
builder.Services.AddSecureMessaging(options => options.MaxMessageSize = 20 * 1024 * 1024);

// Identities
using PrivateIdentity me = await messenger.CreateIdentityAsync(CipherSuite.X25519Ed25519, extractable: true);
string myCard = me.PublicIdentity.ToString();                 // give this to the other party
PublicIdentity bob = PublicIdentity.Parse(bobsCard);          // received from the other party
string check = SafetyNumber.Compute(me.PublicIdentity, bob);  // "12345 67890 …", compare out of band

// Sending
public sealed record ChatMessage(string Text, Attachment? Photo);

[JsonSerializable(typeof(ChatMessage))]
internal sealed partial class AppJson : JsonSerializerContext;

SealedMessage message = await messenger.SealAsync(new ChatMessage("hi", photo), AppJson.Default.ChatMessage, me, bob);
await http.PostAsync(url, new ByteArrayContent(message.Data.ToArray()));

// Receiving
OpenedMessage<ChatMessage> opened = await messenger.OpenAsync(bytes, AppJson.Default.ChatMessage, me, contacts);
// opened.Message, opened.Sender, opened.MessageId, opened.SentAt
```

| Type | Role |
| --- | --- |
| `ISecureMessenger` / `SecureMessenger` | Entry point: create identities, seal and open messages. |
| `CipherSuite` | Suite ID and name; `IsSupportedAsync(subtle)` probes the browser. |
| `PrivateIdentity` | The four `CryptoKey`s and their `PublicIdentity`; `IDisposable`. |
| `PublicIdentity` | Plain data: `Suite`, `Fingerprint`, `ToBytes()`, `ToString()`, `Parse()`, equality. |
| `IIdentityProtector`, `PinProtectedIdentity`, `PasswordProtectedIdentity`, `IdentityProtectionOptions` | Wrapping identities with a PIN and device key, or a password (section 5). |
| `IDeviceKeyStore`, `IndexedDbDeviceKeyStore` | Where device keys live; IndexedDB by default. |
| `SafetyNumber` | `Compute(a, b)` → 60-digit string. |
| `SealedMessage` | `Data`, `MessageId`, `Suite`; base64url helpers. |
| `OpenedMessage<T>` | `Message`, `Sender`, `MessageId`, `SentAt`. |
| `IMessageSerializer<T>`, `JsonMessageSerializer<T>`, `Attachment`, `AttachmentCollection` | Serialization. |
| `ISenderResolver` | Looks up a sender's `PublicIdentity` by fingerprint (the app's contact list). |
| `IIdentityStore` | App-implemented storage for `PinProtectedIdentity` blobs on the device. |
| `SecureMessagingOptions`, `SealOptions`, `MessagePadding` | `MaxMessageSize` (default 20 MiB), `TimeProvider`, padding. |
| `SecureMessagingException` and derived types | Errors (section 9). |

The members are `Task`-based because every operation goes through Web Crypto. Methods are generic over the message type `T`.

## 9. Errors

All derive from `SecureMessagingException : CryptographicException`:

| Exception | When |
| --- | --- |
| `MessageFormatException` | Unknown version, non-zero flags, truncated or malformed data, non-zero padding, or over `MaxMessageSize`. |
| `UnsupportedSuiteException` | Unknown suite ID, suites of the two identities differ, or the browser lacks the suite's algorithms. |
| `MessageAuthenticationException` | AES-GCM decryption fails, or the signature doesn't verify. These are deliberately not told apart. |
| `UnknownSenderException` | The resolver returns no identity for the sender's fingerprint. |
| `IncorrectPinException` | The PIN is wrong. Has `RemainingAttempts`. A changed blob fails the device-key layer first, as `MessageAuthenticationException`, and doesn't count as a wrong PIN. |
| `PinAttemptsExceededException` | Too many wrong PINs: the device key was deleted. Restore from the password backup. |
| `DeviceKeyNotFoundException` | The PIN blob's device key isn't on this device: another device's blob, or forgotten. |
| `IncorrectPasswordException` | The password is wrong (or the backup was changed). |

Errors from the serializer, such as a `JsonException`, are passed through unchanged. They can only happen after
the message has been authenticated.

## 10. Size and memory

The 20 MiB cap is checked before any cryptographic work is done, on both sealing and opening. When sealing, the
serializer writes into a buffer that refuses to grow past the cap, so an oversized message is rejected while it is
being serialized, not after it has been written out in full. At the cap, opening a message holds
roughly four copies of it at once: the sealed bytes, the copy in JavaScript, the decrypted result in JavaScript, and
the decrypted bytes back in .NET. That's about 80 MB peak, which is acceptable for photos. Video and large files would
need a chunked (STREAM-style) format instead. That can come later as a new version byte, without changing the API.

## 11. Testing

- **Unit tests** (no browser): encoding and parsing of every format, all rejection paths (truncation, bad
  flags, trailing non-zero padding, size cap), safety number rendering, attachment converter, Padmé lengths.
- **Browser tests** (in the existing Playwright app): seal/open round trips for both suites, text and a 20 MB
  attachment, tampering of every header and body byte range, wrong recipient, wrong sender, suite mismatch,
  re-sealing to a third party failing verification. For key protection: PIN and password round trips, wrong PIN
  and password, the attempt limit deleting the device key, a PIN blob failing on another device, tampering with
  every blob field, iteration counts outside the bounds being rejected before PBKDF2 runs, and changing the PIN and password.
- **Fixed test vectors**: [`test-vectors/messaging-v1.json`](test-vectors/messaging-v1.json), for both suites:
  identities with their private keys, fingerprints, the safety number, two sealed messages (text; attachments with
  Padmé padding), a password backup and a PIN blob with its device key. They are made by
  [`test-vectors/generate.py`](test-vectors/generate.py), a separate implementation of this document in Python, so
  checking the library against them compares two implementations. The browser tests open every vector, unlock both
  blobs and, with an internal hook that injects the ephemeral key and message ID (and a fixed `TimeProvider`), seal
  each message again: byte for byte for suite 1; for P-256 everything but the signature, since Web Crypto's ECDSA
  signatures are randomized. Other implementations can check theirs against the same file.

## 12. Milestones

1. **Core**: suite 1, identities, `PublicIdentity` encoding, fingerprints and safety numbers, the seal/open format, `JsonMessageSerializer<T>`, errors, unit and browser tests. **Done.** Padmé padding and `CipherSuite.IsSupportedAsync` for suite 1 came with it, since both were small.
2. **Attachments**: `Attachment`, `AttachmentCollection` and the JSON converter, plus the 20 MB browser test. **Done.**
3. **Key protection**: `IIdentityProtector`, both blob formats, the IndexedDB device key store and its JS module, the attempt limit, tests. **Done.** It added `CryptoKey.FromJSObject` / `ToJSObject` to BlazorCrypto, so a device key store, the library's or an app's own, can hand back keys it loads from IndexedDB.
4. **Suite 2 and probing**: P-256 suite, `CipherSuite.IsSupportedAsync`, tests against both suites. **Done.** Each suite's Web Crypto algorithms live on `CipherSuite`, so the rest of the code has no suite-specific branches. Every browser test runs once per suite, and a conformance test opens a sealed message with raw Web Crypto calls and the constants in section 6, so a change to the format or to a suite's algorithms fails even when sealing and opening still agree.
5. **Polish and release**: Padmé padding, test vectors, a two-party chat demo in the sample app, README, and packing the new package in `release.yml` (it ships with BlazorCrypto's version). **Done.** Padmé had come with milestone 1. It also added the `OpenAsync` overload that takes a `JsonTypeInfo<T>` and an expected sender.

## 13. Open questions

- **Group messages, and reading sent messages on other devices**: sealing one message to several recipients (including the sender) by wrapping the content key once per recipient. That needs a new version; not in v1.
- **Account recovery without the password**: a printed recovery key as a second way to unwrap the backup. Not in v1; a forgotten password means a new identity.
- **Key rotation**: a signed statement from the old identity vouching for the new one would let contacts follow it automatically. Not in v1; the app can re-verify.
- **Recipient hint**: v1 headers don't say who a message is for, which hides that from the relay but means an app with several identities has to try each one. A short, optional recipient hint could be a flag.
