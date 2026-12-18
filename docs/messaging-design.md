# BlazorCrypto.Messaging: design

Status: **draft for review**. The public API exists as a compilable skeleton in
[`src/BlazorCrypto.Messaging`](../src/BlazorCrypto.Messaging); nothing is implemented yet.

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
| Key storage | **Interface only** (`IIdentityStore`). The app persists keys; the library imports and exports them. |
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
- **Metadata.** Who talks to whom, when, and roughly how much. Optional padding (section 5.5) hides exact sizes.
- **Deniability.** Signatures are non-repudiable: the recipient can prove to a third party that the sender signed the message.
- **A compromised endpoint**, such as XSS, a malicious browser extension or a tampered app bundle. A web app can't defend against code running in its own origin.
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

### Persistence

The library can't persist keys itself (that would need IndexedDB, which was ruled out). The app chooses where they go:

- `PrivateIdentity.ExportAsync()` gives `PrivateIdentityData`: the suite plus the PKCS#8 encoding of both private keys.
  This only works for identities created with `extractable: true`.
- `ISecureMessenger.ImportIdentityAsync(PrivateIdentityData, extractable)` restores it.
  Imported keys are non-extractable unless asked otherwise.
- `IIdentityStore` is the interface an app implements, for example on top of its own encrypted backend or a
  password-wrapped blob in local storage. The library ships no implementation in v1.

The docs will be explicit that persisting a private identity makes it extractable, which weakens what
non-extractable keys normally guarantee. An IndexedDB store (which can keep non-extractable `CryptoKey`s) is a
possible follow-up package.

## 5. Message format

All integers are big-endian. `||` is concatenation.

### 5.1 Outer message (what the app stores and sends)

```
SealedMessage = header || AES-256-GCM(key, iv, aad = header, plaintext = inner)   (16-byte tag at the end)

header        = version (1, = 0x01) || suite (1) || flags (1, = 0x00) || ephemeral agreement public key (32 | 65)
```

The header is authenticated as AES-GCM associated data, so changing the version, suite, flags or ephemeral key
makes decryption fail. Non-zero flags are rejected in v1; they are reserved for later options.

### 5.2 Key derivation

```
shared  = ECDH / X25519 (ephemeral private key, recipient agreement public key)     [deriveBits, full length]
okm     = HKDF-SHA-256(ikm  = shared,
                       salt = ephemeral public key || recipient agreement public key,
                       info = "BlazorCrypto.Messaging/v1/seal" || suite, length = 44 bytes)
key, iv = okm[0..32], okm[32..44]
```

Every message has a fresh ephemeral key, so each AES key is used exactly once and the derived IV is safe. The AES
key is imported non-extractable, and the ephemeral key pair is discarded right after sealing.

### 5.3 Inner plaintext (only the recipient sees this)

```
inner      = message id (16, random) || sent at (8, Unix time in ms, from TimeProvider)
          || sender fingerprint (32) || signature (64)
          || body || padding (zero bytes)
body       = content length (4) || content || attachment count (2) || { attachment length (4) || attachment bytes }*
```

`content` is what `IMessageSerializer<T>` produced. Attachment metadata (file name, media type) lives in the content.
The attachment section holds only the raw bytes. A parser reads `body` exactly; whatever follows must be zero bytes
(padding), or the message is rejected.

### 5.4 Signature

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

### 5.5 Padding (optional)

`SealOptions.Padding = MessagePadding.Padme` pads `inner` to the [Padmé](https://lbarman.ch/blog/padme/) length,
so the size leaks at most about 12% more information than the size bucket. The default is `None`. Text messages
are small, so the cost of padding is negligible for them. Images already vary widely in size.

### 5.6 Overhead

For suite 1, a message is 35 bytes of header + 120 bytes of fixed inner fields + 6 bytes of body framing + 16 bytes
of tag = **177 bytes** more than the serialized content, plus 4 bytes per attachment. A short text message is
about 200 bytes before base64.

## 6. Serialization and attachments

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
  through an internal ambient context set for the duration of the (synchronous) serializer call.
- A custom serializer (MessagePack, protobuf, …) implements the interface and calls `attachments.Add` / `attachments[i]` itself.
- Compression is a **non-goal**. Images are already compressed, and compressing before encrypting can leak content through the message size.

## 7. Public API (skeleton)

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
| `ISecureMessenger` / `SecureMessenger` | Entry point: create and import identities, seal and open messages. |
| `CipherSuite` | Suite ID and name; `IsSupportedAsync(subtle)` probes the browser. |
| `PrivateIdentity` | The four `CryptoKey`s, with `PublicIdentity` and `ExportAsync()`; `IDisposable`. |
| `PublicIdentity` | Plain data: `Suite`, `Fingerprint`, `ToBytes()`, `ToString()`, `Parse()`, equality. |
| `PrivateIdentityData` | Exported private keys for an `IIdentityStore`. |
| `SafetyNumber` | `Compute(a, b)` → 60-digit string. |
| `SealedMessage` | `Data`, `MessageId`, `Suite`; base64url helpers. |
| `OpenedMessage<T>` | `Message`, `Sender`, `MessageId`, `SentAt`. |
| `IMessageSerializer<T>`, `JsonMessageSerializer<T>`, `Attachment`, `AttachmentCollection` | Serialization. |
| `ISenderResolver` | Looks up a sender's `PublicIdentity` by fingerprint (the app's contact list). |
| `IIdentityStore` | App-implemented persistence for `PrivateIdentityData`. |
| `SecureMessagingOptions`, `SealOptions`, `MessagePadding` | `MaxMessageSize` (default 20 MiB), `TimeProvider`, padding. |
| `SecureMessagingException` and derived types | Errors (section 8). |

The members are `Task`-based because every operation goes through Web Crypto. Methods are generic over the message type `T`.

## 8. Errors

All derive from `SecureMessagingException : CryptographicException`:

| Exception | When |
| --- | --- |
| `MessageFormatException` | Unknown version, non-zero flags, truncated or malformed data, non-zero padding, or over `MaxMessageSize`. |
| `UnsupportedSuiteException` | Unknown suite ID, suites of the two identities differ, or the browser lacks the suite's algorithms. |
| `MessageAuthenticationException` | AES-GCM decryption fails, or the signature doesn't verify. These are deliberately not told apart. |
| `UnknownSenderException` | The resolver returns no identity for the sender's fingerprint. |

Errors from the serializer, such as a `JsonException`, are passed through unchanged. They can only happen after
the message has been authenticated.

## 9. Size and memory

The 20 MiB cap is checked before any work is done, on both sealing and opening. At the cap, opening a message holds
roughly four copies of it at once: the sealed bytes, the copy in JavaScript, the decrypted result in JavaScript, and
the decrypted bytes back in .NET. That's about 80 MB peak, which is acceptable for photos. Video and large files would
need a chunked (STREAM-style) format instead. That can come later as a new version byte, without changing the API.

## 10. Testing

- **Unit tests** (no browser): encoding and parsing of every format, all rejection paths (truncation, bad
  flags, trailing non-zero padding, size cap), safety number rendering, attachment converter, Padmé lengths.
- **Browser tests** (in the existing Playwright app): seal/open round trips for both suites, text and a 20 MB
  attachment, tampering of every header and body byte range, wrong recipient, wrong sender, suite mismatch,
  re-sealing to a third party failing verification, export/import of identities.
- **Fixed test vectors**: an internal hook lets the ephemeral key, message ID and timestamp be injected, so tests
  can check against stored sealed messages. Those vectors are published in the repository so other implementations can check theirs.

## 11. Milestones

1. **Core**: suite 1, identities, `PublicIdentity` encoding, fingerprints and safety numbers, the seal/open format, `JsonMessageSerializer<T>`, errors, unit and browser tests.
2. **Attachments**: `Attachment`, `AttachmentCollection` and the JSON converter, plus the 20 MB browser test.
3. **Suite 2 and probing**: P-256 suite, `CipherSuite.IsSupportedAsync`, tests against both suites.
4. **Polish and release**: Padmé padding, test vectors, a two-party chat demo in the sample app, README, and packing the new package in `release.yml` (it ships with BlazorCrypto's version).

## 12. Open questions

- **Group or multi-device messages**: sealing one message to several recipients by wrapping the content key once per recipient. That needs a new version; not in v1.
- **Key rotation**: a signed statement from the old identity vouching for the new one would let contacts follow it automatically. Not in v1; the app can re-verify.
- **Recipient hint**: v1 headers don't say who a message is for, which hides that from the relay but means an app with several identities has to try each one. A short, optional recipient hint could be a flag.
