# BlazorCrypto.Messaging: design

Status: **implemented**. All milestones (section 12) are done in
[`src/BlazorCrypto.Messaging`](../src/BlazorCrypto.Messaging), which ships as the `BlazorCrypto.Messaging` NuGet
package with BlazorCrypto's version. Fixed test vectors are in [`test-vectors`](test-vectors). The package is a
**pre-release**: the format may still change between versions, as it did from 0.2.0 to 0.3.0 (section 12).

## 1. Goal

Let two parties exchange end-to-end encrypted messages from Blazor WebAssembly. A message can also go to several
recipients at once, including the sender, so they can read what they sent on another device. A message is any C# object
(`SealAsync<T>` / `OpenAsync<T>`). It can be anything from a line of text to an object carrying a full-size image.
The server, or any other channel in between, only ever sees opaque bytes.

The library builds on [BlazorCrypto](../README.md) and uses only the browser's Web Crypto API for cryptography.
It never transports anything: sending, storing and routing the sealed bytes is the app's job.

### Decisions taken

| Topic | Decision |
| --- | --- |
| Security model | **Sealed messages**: every message is self-contained, with a fresh ephemeral key and the sender's signature. No session state. |
| Recipients | **1 to 64 per message.** The content is encrypted once and its key wrapped for each recipient; `SealOptions.IncludeSender` adds the sender. A recipient can be **removed** later, with or without keys (section 6.5). |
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
- **Recipient binding**: a message signed for Bob can't be re-encrypted and forwarded to Carol as if it had been sent
  to her, and nobody can add or remove a recipient of a multi-recipient message.
- **Hidden sender**: the sender's identity is inside the encryption, so the relay can't read it from the message.
- **Sender-side forward secrecy**: the ephemeral private key is discarded after sealing, so a later leak of
  the sender's keys doesn't expose messages they sent.

**Does not protect against** (non-goals, documented for users):

- **Recipient key compromise.** Whoever gets the recipient's agreement private key can open every message ever
  sealed to it. Ratcheting sessions (Double Ratchet) would fix this, but they need per-conversation state and were
  ruled out. The wire format's version byte leaves room to add them later.
- **Replays.** A message can be delivered twice. Each message carries a random `MessageId` and the sender's
  timestamp, and both are signed; deduplicating is up to the app.
- **Metadata.** Who talks to whom, when, and roughly how much. Optional padding (section 6.6) hides exact sizes.
  The relay also sees how many recipients a message has, though not who they are.
- **Recipients hiding from each other.** Every recipient of a message can see the full recipient list.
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
For suite 1 the encoding is 66 bytes, or 88 base64url characters. A rotatable identity (section 4.1) uses version
0x02 and adds a 32-byte commitment.

### Fingerprint and safety number

- **Fingerprint**: `SHA-256("BlazorCrypto.Messaging/v1/fingerprint" || PublicIdentity encoding)`, 32 bytes.
  Used inside messages to name the sender, and as the key for `ISenderResolver` lookups.
- **Safety number** for parties A and B: put the two fingerprints in lexicographic order and compute
  `SHA-512("BlazorCrypto.Messaging/v1/safety-number" || first || second)`. The result is shown as 60 decimal digits in
  12 groups of 5: group *i* is bytes `5i .. 5i+4` of the hash read as a big-endian integer, modulo 100000. Both users see the same number, and compare it in person or over a trusted channel.

### 4.1 Rotatable identities

An identity can be created **rotatable** (`CreateIdentityAsync(suite, extractable: true, rotatable: true)`). It then
generates a second set of keys, its *next keys*, and its public identity commits to them:

```
PublicIdentity (rotatable) = version (1, = 0x02) || suite (1) || signing public key || agreement public key || commitment (32)
commitment                 = SHA-256("BlazorCrypto.Messaging/v1/next-keys" || next keys' public identity, version 0x01)
```

The commitment covers only the next keys, never their own commitment, so a chain of rotations doesn't need to be
known in advance. The next keys are in the same suite. Version 0x01 identities are unchanged and can never rotate.

- **The flag is fixed for the identity's life.** It is part of the encoding, so the fingerprint and the safety number
  cover it: stripping the commitment from a rotatable identity, or adding one to a fixed identity, gives a different
  identity that contacts don't trust. There is no way to turn rotation on later, because a statement signed by the
  current key is exactly what a thief would forge.
- **The next keys live only in the password backup** (section 5.4), never in a PIN blob. A stolen device holding a
  PIN blob and its device key has the current keys but not the next ones, so it can't rotate the identity. Rotating
  means restoring the backup with the password. `PrivateIdentity.HasNextKeys` says whether an object holds them, and `CanRotate` whether it can also rotate (it
  and its next keys are extractable; revoking doesn't need that).
- **Rotatable identities must be extractable**, since the backup has to wrap the next keys. They are 32 bytes larger:
  98 bytes (131 base64url characters) for suite 1.

`RotateAsync(identity, rotatable = true)` moves to the next keys. With `rotatable: true` the new identity commits to
fresh next keys of its own; with `false` it is fixed and this is the last rotation. The old object hands its next
keys to the new identity. The new identity's PIN blob and backup replace the old ones; keep the old private keys as
long as messages sealed to them matter, because rotation doesn't re-encrypt anything.

### 4.2 Rotation statements

`RotateAsync` and `RevokeAsync` return a `RotationStatement` for the app to give every contact:

```
statement = version (1, = 0x01) || kind (1: 0x01 rotate, 0x02 revoke) || issued at (8, Unix ms)
         || identity length (2) || identity || successor length (2) || successor
         || identity's signature || successor's signature (only with a successor)
signed    = "BlazorCrypto.Messaging/v1/rotation" || everything before the signatures
```

`VerifyRotationAsync` accepts exactly these cases:

| Identity | Kind | Successor | Signed by |
| --- | --- | --- | --- |
| rotatable | rotate | the committed keys, as the new identity (version 0x02 to stay rotatable, 0x01 for a last rotation) | the identity and the committed keys |
| rotatable | revoke | the committed keys, version 0x01 | the identity and the committed keys |
| fixed | revoke | none | the identity |

Anything else is rejected: a rotation of a fixed identity, a successor that isn't the committed keys, or a rotatable
identity revoked with its current key alone. So a thief who has only the current key (from a stolen device) can
neither rotate a rotatable identity to keys of their own nor lock its owner out by revoking it. A fixed identity can
be revoked by anyone holding its key, which is what is wanted after a compromise.

`FollowRotationsAsync(identity, statements)` verifies every statement, then follows the chain from the identity the
app trusts to the latest one, in any order and ignoring statements about other identities. It returns the current
identity, whether it was revoked, and the identities left behind (keep them: old messages are signed by them, and
recipient lists name their fingerprints). There is no sequence number: each statement names the identity it
replaces, so the chain gives the order, and a replayed old statement can't move a contact backwards.

**Conflicts.** Two valid statements that disagree about one identity (different successors, or a rotation and a
revocation) about an identity on the chain being followed, or a chain that loops, throw `RotationConflictException`.
Conflicts about identities off the chain are ignored, so statements can come from a shared feed. Only someone with the next keys can make
either, so the owner rotated twice (say, from two devices restored from the same backup) or the backup was stolen.
The app should not follow either automatically, and should ask the users to compare safety numbers.

**What rotation doesn't protect against.**
- **A stolen password backup** together with the password gives the next keys, so the thief can rotate the identity
  to keys of their own. Rotation protects against a stolen device, not a stolen backup and password.
- **Statements are only as fresh as the app makes them.** A contact who never receives a statement keeps sealing to
  the old identity. Distributing statements, like distributing identities, is the app's job.
- **Contacts should still be told.** Following a rotation automatically is safe given the commitment, but the app
  should show that the key changed and that the safety number is new.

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
                         || [next keys length (2) || next keys' public identity, version 0x01]   (rotatable identities only)
                         || wrapped signing key || wrapped agreement key
                         || [wrapped next signing key || wrapped next agreement key]            (rotatable identities only)
```

A rotatable identity's backup holds its next keys (section 4.1), wrapped with roles `next-signing` and
`next-agreement`. Their public half is in the header, so it is authenticated with the rest, and decoding rejects next
keys that aren't the ones the identity committed to before anything is unwrapped. `CreateBackupAsync` refuses a
rotatable identity that doesn't hold its next keys (one unlocked with a PIN), so a backup can't silently lose them.
The PIN blob never holds them.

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
SealedMessage = envelope || AES-256-GCM(content key, content iv, aad = header || content iv, plaintext = inner)   (16-byte tag at the end)

envelope      = header || presence mask || stanza * (recipients still present) || content iv (12)
header        = version (1, = 0x01) || suite (1) || flags (1: bit 0x01 a disclosure key message, bit 0x02 recipient hints) || recipient count (1, 1..64)
             || ephemeral agreement public key (32 | 65)
presence mask = ceil(recipient count / 8) bytes; bit i (byte i / 8, value 1 << (i % 8)) is set while recipient i's
                stanza is present
stanza        = AES-256-GCM(kek_i, iv_i, aad = header, plaintext = content key (32))           (48 bytes;
                52 with a recipient hint, 6.2.1)
```

A message is encrypted once, with a random content key and IV, however many recipients it has. The content key is
then wrapped once per recipient in a **stanza**. All stanzas use the message's single ephemeral key, so adding a
recipient costs one key agreement and 48 bytes, not a second copy of the content.

- The recipient count is the number the message was **sealed** to; it never changes. The presence mask says which
  of them still have a stanza, in sealing order. A freshly sealed message has every bit set. Bits past the count
  must be zero, and at least one must be set.
- Stanzas carry no names. A relay sees only how many recipients a message has (and which positions were removed),
  not who they are. A recipient finds its stanza by trying each one; a stanza that isn't theirs fails its GCM tag,
  which is cheap. The position of the stanza that opens tells the recipient its index in the signed recipient list.
- Each stanza is bound to the header, and the content to the header and content IV, so changing the version, suite,
  flags, count, ephemeral key or IV makes opening fail. The mask and stanzas are deliberately **not** bound to the
  content or the signature, so a recipient can be removed later (section 6.5). Flag bit `0x01` marks the key message of a
  disclosure (section 6.8), and bit `0x02` a message with recipient hints (section 6.2.1); the other bits must be
  zero and are reserved for later options.
- More than 64 recipients is refused when sealing and when opening.

### 6.2 Key derivation

```
For each recipient i:
shared_i      = ECDH / X25519 (ephemeral private key, recipient_i agreement public key)     [deriveBits, full length]
okm_i         = HKDF-SHA-256(ikm  = shared_i,
                             salt = ephemeral public key || recipient_i agreement public key,
                             info = "BlazorCrypto.Messaging/v1/seal" || suite, length = 48 bytes)
kek_i, iv_i   = okm_i[0..32], okm_i[32..44]
hint_i        = okm_i[44..48]                       (used only by messages with recipient hints, 6.2.1)
```

HKDF's output is prefix-stable, so `kek_i` and `iv_i` are the same whether 44 or 48 bytes are derived.

Every message has a fresh ephemeral key, and the salt includes each recipient's key, so every key-wrapping key is
used exactly once and its derived IV is safe. The content key and IV come from `crypto.getRandomValues` and are used
once. All keys are imported non-extractable, and the ephemeral key pair is discarded right after sealing.

### 6.2.1 Recipient hints (optional)

Without hints a recipient finds its stanza by trying each one (6.1), and an app with several identities tries each
identity against each stanza. With `SealOptions.RecipientHints = true` the header's flag bit `0x02` is set, and
every stanza starts with that recipient's 4-byte hint:

```
hinted stanza = hint_i (4) || AES-256-GCM(kek_i, iv_i, aad = header || hint_i, plaintext = content key (32))   (52 bytes)
```

- Opening derives `hint_i` with the key agreement it does anyway, compares it with each stanza's hint, and decrypts
  only the stanzas whose hint matches (normally one, and none for an identity the message isn't for). A stanza whose
  hint doesn't match is never tried, so a changed hint stops only its own recipient, like any changed stanza (6.5).
- The hint comes from the shared secret, so without the recipient's private key it can't be computed or linked to
  an identity. Every message has a fresh ephemeral key, so one recipient's hints in different messages look
  unrelated. A relay learns nothing it didn't already know: how many stanzas there are.
- 4 bytes make a false match on another recipient's stanza about 1 in 4 billion per stanza; it costs one failed
  decryption and nothing else.
- The hint is in the stanza's associated data, and the flag is in the header, which the stanzas, the content and the
  signature all cover. Removing a recipient (6.5) removes the hint with the stanza. A disclosure's original (6.8)
  keeps the header with the flag but leaves out the hints with the stanzas; its key message can have hints too.
- Hints cost 4 bytes per recipient. The default is off, since an app with one identity and a few recipients gains
  little.

### 6.3 Inner plaintext (only the recipients see this)

```
inner      = message id (16, random) || sent at (8, Unix time in ms, from TimeProvider)
          || sender fingerprint (32) || signature (64)
          || recipient fingerprints (32 * recipient count, in sealing order)
          || body || padding (zero bytes)
body       = content length (4) || content || attachment count (2) || { attachment length (4) || attachment bytes }*
```

`content` is what `IMessageSerializer<T>` produced. Attachment metadata (file name, media type) lives in the content.
The attachment section holds only the raw bytes. A parser reads `body` exactly; whatever follows must be zero bytes
(padding), or the message is rejected. A recipient fingerprint listed twice is rejected.

The recipient list is inside the encryption, so only the recipients see it. Each recipient learns who else received
the message; `OpenedMessage<T>.RecipientFingerprints` returns the list as it was sealed, removed recipients included.

### 6.4 Signature

```
signed   = "BlazorCrypto.Messaging/v1/sign" || header || content iv || recipient fingerprints || sender fingerprint
        || message id || sent at || SHA-256(body)
signature = Sign(sender signing private key, signed)       [Ed25519, or ECDSA P-256 with SHA-256]
```

- Covering the **header** binds the signature to this ephemeral key, suite and recipient count. Only the sender
  (who discards the ephemeral private key) and recipient i (who can derive kek_i) can make a stanza that opens for
  recipient i, so nobody else can add or replace one.
- Covering the **recipient fingerprints** fixes who the message is for. Opening also checks that the fingerprint at
  the position of the stanza that opened is the opener's own. Together these stop a recipient from re-sealing a
  signed message to someone else, and stop stanzas being swapped or moved to another position.
- `SHA-256(body)` is computed with `SubtleCrypto.digest`, so a 20 MB body isn't passed to the signing function a second time.
- Opening a message finds this identity's stanza, decrypts the content, finds the sender identity from its
  fingerprint (`ISenderResolver`, or an `expectedSender` argument), checks that the sender's suite matches, checks
  the recipient list, then verifies the signature. Only after that is the content deserialized, so the serializer
  never sees unauthenticated input.

### 6.4.1 Opening your own messages

`SealOptions.IncludeSender = true` appends the sender's own identity to the recipients (unless it is already
listed), so the sender can open the message later on any device where they unlock their identity, including a new
device restored from the password backup (section 5.3). Without it, a sender cannot open what they sent.

### 6.5 Removing a recipient

A recipient can be removed from a sealed message: its stanza is deleted and its bit in the presence mask cleared.
Nothing else changes, so the result still opens, with a valid signature, for every other recipient, and the removed
one finds no stanza of theirs. An app uses this to hide a message from one recipient (delete their access, keep the
others'), or to drop the copies an identity can no longer open after its owner resets their keys.

- **Keyless, by position:** `SealedMessage.RemoveRecipient(bytes, index)` (or `WithoutRecipient(index)`) needs no
  identity, so a server can do it. The index is the position in the list the message was sealed to, with the sender
  last if `IncludeSender` added them. The message doesn't say who is at which position, so the app records the order.
  `SealedMessage.GetRecipientPresence(bytes)` reads which positions are still present.
- **By fingerprint, with keys:** `ISecureMessenger.RemoveRecipientAsync(bytes, opener, fingerprint)` decrypts the
  recipient list with any remaining recipient's identity, finds the position, and removes it. It does not verify
  the sender's signature (no sender identity is needed), so a dishonest co-recipient could at worst misdirect a
  removal, which anyone who can change the stored bytes could do anyway.
- The last remaining recipient can't be removed (delete the message instead), nor one already removed.
- `OpenedMessage<T>.RecipientFingerprints` still lists removed recipients: it is the signed list as sealed.

What it does not do:

- **It is not revocation.** It deletes data. A removed recipient who kept the earlier bytes, or the decrypted
  content, can still read it. It hides the message from them only where the app's storage is the only copy.
- **Stanzas aren't integrity-protected for the other recipients.** Because the mask and stanzas are left out of the
  signature and the content's associated data, anyone who can change the stored bytes can delete or corrupt one
  recipient's stanza without the others noticing. That recipient then can't open the message, which is exactly
  what removal does, and is no more than deleting the message would do. No one can add a recipient, read the
  content, or change what any recipient sees when they open it.

### 6.6 Padding (optional)

`SealOptions.Padding = MessagePadding.Padme` pads `inner` to the [Padmé](https://lbarman.ch/blog/padme/) length,
so the size leaks at most about 12% more information than the size bucket. The default is `None`. Text messages
are small, so the cost of padding is negligible for them. Images already vary widely in size.

### 6.7 Overhead

For suite 1 and one recipient, a message is 97 bytes of envelope (36 header + 1 mask + 48 stanza + 12 IV) + 152
bytes of fixed inner fields (120 + one 32-byte recipient fingerprint) + 6 bytes of body framing + 16 bytes of tag =
**271 bytes** more than the serialized content, plus 4 bytes per attachment. Each further recipient adds **80
bytes** (a 48-byte stanza and a 32-byte fingerprint), plus a mask byte for every 8 recipients, so a message the
sender can also open is 351 bytes larger than its content. Removing a recipient takes their 48-byte stanza out.
Recipient hints (6.2.1) add **4 bytes per recipient**, so a hinted one-recipient message is 275 bytes larger than its
content. Suite 2's ephemeral key is 65 bytes, so its header is 69 bytes and the one-recipient overhead is **304 bytes**; its
signatures are 64 bytes too (IEEE P1363 `r || s`, as Web Crypto produces them).

### 6.8 Disclosing a message to a third party

A recipient can show a message they received to someone else, such as a moderator, in a way that person can check:
the content really is what the original sender signed, sent to the recipients it lists, and the one handing it
over was one of them. The discloser hands over the message's content key, never their private key, so only that
one message is revealed.

```
DisclosurePackage = marker (1, = 0xD1) || key message length (4, big-endian, 1..16384) || key message || original

original     = header || content iv || ciphertext       (the disclosed message without its mask and stanzas)
key message  = an ordinary sealed message (6.1-6.4) from the discloser to the package's recipients, with
               flags = 0x01 and the content 0x01 (version) || content key (32) || SHA-256(original) (32)
```

- `ISecureMessenger.DiscloseAsync(sealedMessage, discloser, recipients)` opens the message with the discloser's
  identity, checks that the signed recipient list names the discloser at its stanza's position, and seals the
  content key and the original's hash to the recipients. The caller never sees the key. It does not verify the
  original sender's signature, so it needs no sender identity; the package's recipients do.
- `OpenDisclosureAsync<T>(package, serializer, recipient, senders)` (or with an expected discloser and an expected
  sender) opens the key message, which verifies the discloser's signature over the key and hash; compares the hash
  with the original; decrypts the original with the key; checks that the discloser is in the original's signed
  recipient list; then verifies the original sender's signature and deserializes. `OpenedDisclosure<T>` has the
  message, its sender, ID, sent time and recipient fingerprints, and the discloser, disclosure ID and disclosure time.
- The original leaves out the mask and stanzas, so a disclosure doesn't reveal the other recipients' wrapped keys,
  and the same message discloses identically before and after a recipient is removed. A removed recipient can no
  longer disclose it, since they no longer have a stanza.
- The flag keeps the two kinds of message apart: `OpenAsync` rejects a key message (flags 0x01) and a package (first
  byte 0xD1) with `MessageFormatException`, and `OpenDisclosureAsync` rejects an ordinary message. A key message
  never carries attachments.
- `SealOptions` apply to the key message, so `IncludeSender` lets the discloser open their own disclosure.

What each check stops:

| Attempt | Caught by |
| --- | --- |
| A random or wrong key | Decrypting the original fails its GCM tag. |
| The key of one message paired with another | The hash in the key message doesn't match the original, or the original doesn't decrypt. |
| An original changed by the discloser, re-encrypted under the key they know | The original sender's signature fails. |
| A key handed over by someone who wasn't a recipient (a leaked key) | The discloser isn't in the original's signed recipient list. |
| A changed package or key message | The key message's stanza, GCM tag or the discloser's signature. |

What it does not do:

- **Non-repudiation is the point.** A disclosure proves to anyone who opens it that the original sender signed the
  content. That was already true of every message (section 2, "Deniability"); disclosing just makes
  it checkable by a third party.
- **Attachments are revealed too.** The whole message, including every attachment, is disclosed.
- **It reveals the recipient list.** The package's recipients see every fingerprint the message was sealed to.
- **It can't be taken back.** The package's recipients have the content key, and can disclose the message onwards
  in the same way only if they were original recipients; anyone can still pass on the decrypted content itself.
- **A key per message.** Every message has its own content key, so a disclosure reveals that one message only.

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

SealedMessage message = await messenger.SealAsync(new ChatMessage("hi", photo), AppJson.Default.ChatMessage, me, bob,
    new SealOptions { IncludeSender = true });               // me can open it too, on any device
SealedMessage group = await messenger.SealAsync(chat, AppJson.Default.ChatMessage, me, [bob, carol]);
byte[] withoutCarol = SealedMessage.RemoveRecipient(group.Data, 1);     // no keys needed: position in [bob, carol]
SealedDisclosure report = await messenger.DiscloseAsync(received, me, moderator);   // section 6.8
await http.PostAsync(url, new ByteArrayContent(message.Data.ToArray()));

// Receiving
OpenedMessage<ChatMessage> opened = await messenger.OpenAsync(bytes, AppJson.Default.ChatMessage, me, contacts);
// opened.Message, opened.Sender, opened.MessageId, opened.SentAt, opened.RecipientFingerprints

// Moderating
OpenedDisclosure<ChatMessage> shown = await messenger.OpenDisclosureAsync(report.Data, AppJson.Default.ChatMessage, moderatorIdentity, contacts);
// shown.Message, shown.Sender, shown.Discloser, shown.RecipientFingerprints, …

// Rotating (sections 4.1 and 4.2)
using PrivateIdentity rotatable = await messenger.CreateIdentityAsync(suite, extractable: true, rotatable: true);
IdentityRotation rotation = await messenger.RotateAsync(restoredFromBackup);   // send rotation.Statement to contacts
RotationResult latest = await messenger.FollowRotationsAsync(contactIdentity, statements);
```

| Type | Role |
| --- | --- |
| `ISecureMessenger` / `SecureMessenger` | Entry point: create identities, seal messages to one or more recipients, open them, remove a recipient by fingerprint, disclose a message to a third party, and rotate, revoke and follow identities. |
| `CipherSuite` | Suite ID and name; `IsSupportedAsync(subtle)` probes the browser. |
| `PrivateIdentity` | The four `CryptoKey`s and their `PublicIdentity`; `HasNextKeys`, `CanRotate`; `IDisposable`. |
| `PublicIdentity` | Plain data: `Suite`, `Fingerprint`, `IsRotatable`, `NextKeyCommitment`, `ToBytes()`, `ToString()`, `Parse()`, equality. |
| `RotationStatement`, `RotationKind`, `IdentityRotation`, `RotationResult` | Rotation and revocation statements and what rotating and following return (section 4.2). |
| `IIdentityProtector`, `PinProtectedIdentity`, `PasswordProtectedIdentity`, `IdentityProtectionOptions` | Wrapping identities with a PIN and device key, or a password (section 5). |
| `IDeviceKeyStore`, `IndexedDbDeviceKeyStore` | Where device keys live; IndexedDB by default. |
| `SafetyNumber` | `Compute(a, b)` → 60-digit string. |
| `SealedMessage` | `Data`, `MessageId`, `Suite`; base64url helpers; `WithoutRecipient`, `RemoveRecipient` and `GetRecipientPresence` (section 6.5). |
| `OpenedMessage<T>` | `Message`, `Sender`, `MessageId`, `SentAt`, `RecipientFingerprints`. |
| `SealedDisclosure`, `OpenedDisclosure<T>` | A disclosure package (`Data`, `DisclosureId`, `MessageId`, `Suite`) and what opening one returns (section 6.8). |
| `IMessageSerializer<T>`, `JsonMessageSerializer<T>`, `Attachment`, `AttachmentCollection` | Serialization. |
| `ISenderResolver` | Looks up a sender's `PublicIdentity` by fingerprint (the app's contact list). |
| `IIdentityStore` | App-implemented storage for `PinProtectedIdentity` blobs on the device. |
| `SecureMessagingOptions`, `SealOptions`, `MessagePadding` | `MaxMessageSize` (default 20 MiB), `TimeProvider`, padding, `IncludeSender`, `RecipientHints`. |
| `SecureMessagingException` and derived types | Errors (section 9). |

The members are `Task`-based because every operation goes through Web Crypto. Methods are generic over the message type `T`.

## 9. Errors

All derive from `SecureMessagingException : CryptographicException`:

| Exception | When |
| --- | --- |
| `MessageFormatException` | Unknown version, unknown flags, a disclosure package or key message given to `OpenAsync` (or a message to `OpenDisclosureAsync`), a malformed disclosure package, a recipient count outside 1 to 64, a presence mask with no recipient or a bit past the count, a recipient listed twice, truncated or malformed data, non-zero padding, or over `MaxMessageSize`. |
| `UnsupportedSuiteException` | Unknown suite ID, the suites of the sender and a recipient differ, or the browser lacks the suite's algorithms. |
| `MessageAuthenticationException` | No stanza is for this identity (never sealed to it, or removed), AES-GCM decryption fails, the signed recipient list doesn't name this identity at its stanza's position, or the signature doesn't verify. For a disclosure also: the key doesn't match the original, or the discloser wasn't one of its recipients. These are deliberately not told apart, except that the last two have their own messages. |
| `UnknownSenderException` | The resolver returns no identity for the sender's (or discloser's) fingerprint, or it isn't the expected one. |
| `IncorrectPinException` | The PIN is wrong. Has `RemainingAttempts`. A changed blob fails the device-key layer first, as `MessageAuthenticationException`, and doesn't count as a wrong PIN. |
| `PinAttemptsExceededException` | Too many wrong PINs: the device key was deleted. Restore from the password backup. |
| `DeviceKeyNotFoundException` | The PIN blob's device key isn't on this device: another device's blob, or forgotten. |
| `IncorrectPasswordException` | The password is wrong (or the backup was changed). |
| `RotationConflictException` | Two valid rotation statements disagree about one identity, or a chain of them loops (section 4.2). |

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
  re-sealing to a third party failing verification. For several recipients: each one opening and seeing the signed
  list, the sender opening their own copy with `IncludeSender`, swapping, removing, duplicating or miscounting
  stanzas, 64 recipients, and invalid recipient lists. For removal: by position and by fingerprint, the others
  still opening it with a valid signature, the removed one not, every changed byte, and the errors. For key protection: PIN and password round trips, wrong PIN
  and password, the attempt limit deleting the device key, a PIN blob failing on another device, tampering with
  every blob field, iteration counts outside the bounds being rejected before PBKDF2 runs, and changing the PIN and password.
  For recipient hints: every recipient opening a hinted message,
  hints differing per recipient and per message, a changed or swapped hint stopping only its own recipient, every
  changed byte, the flag set or cleared, removal, and disclosure. For disclosure: a genuine package for one or more recipients, attachments, expected identities, after a recipient
  is removed, a discloser who wasn't a recipient, a wrong or mismatched key, a forged original, every changed byte of
  the package, and packages and messages mistaken for one another. For rotation: creating rotatable identities, rotating
  and verifying, the next keys being only in the backup (a PIN-unlocked identity can't rotate, revoke or back up), a
  thief with the current key and keys of their own being rejected, a fixed identity only revoking itself, revoking
  a rotatable identity needing its next keys, every changed byte of a statement, following chains in any order with
  replays and revocation, conflicts, and old messages still opening after a rotation.
- **Fixed test vectors**: [`test-vectors/messaging-v1.json`](test-vectors/messaging-v1.json), for both suites:
  identities with their private keys, fingerprints, the safety number, four sealed messages (text; attachments with
  Padmé padding; one to the recipient and the sender; the same with the recipient removed; one with recipient hints), a password backup, a PIN blob with its device key, the recipient disclosing the message to a moderator, and a chain of rotatable identities with a rotation, two revocations and a backup holding next keys. They are made by
  [`test-vectors/generate.py`](test-vectors/generate.py), a separate implementation of this document in Python, so
  checking the library against them compares two implementations. The browser tests open every vector as each of its recipients, unlock both
  blobs and, with internal hooks that inject the ephemeral key, content key, content IV and message ID (and a fixed
  `TimeProvider`), seal each message again: byte for byte for suite 1; for P-256 everything but the signature, since Web Crypto's ECDSA
  signatures are randomized. The moderator opens the vector disclosure, and the library discloses the message again with the vector's
  random values: byte for byte for suite 1; for P-256 the original and the key message's envelope. Other implementations can check theirs against the same file.

## 12. Milestones

1. **Core**: suite 1, identities, `PublicIdentity` encoding, fingerprints and safety numbers, the seal/open format, `JsonMessageSerializer<T>`, errors, unit and browser tests. **Done.** Padmé padding and `CipherSuite.IsSupportedAsync` for suite 1 came with it, since both were small.
2. **Attachments**: `Attachment`, `AttachmentCollection` and the JSON converter, plus the 20 MB browser test. **Done.**
3. **Key protection**: `IIdentityProtector`, both blob formats, the IndexedDB device key store and its JS module, the attempt limit, tests. **Done.** It added `CryptoKey.FromJSObject` / `ToJSObject` to BlazorCrypto, so a device key store, the library's or an app's own, can hand back keys it loads from IndexedDB.
4. **Suite 2 and probing**: P-256 suite, `CipherSuite.IsSupportedAsync`, tests against both suites. **Done.** Each suite's Web Crypto algorithms live on `CipherSuite`, so the rest of the code has no suite-specific branches. Every browser test runs once per suite, and a conformance test opens a sealed message with raw Web Crypto calls and the constants in section 6, so a change to the format or to a suite's algorithms fails even when sealing and opening still agree.
5. **Polish and release**: Padmé padding, test vectors, a two-party chat demo in the sample app, README, and packing the new package in `release.yml` (it ships with BlazorCrypto's version). **Done.** Padmé had come with milestone 1. It also added the `OpenAsync` overload that takes a `JsonTypeInfo<T>` and an expected sender.
6. **Multiple recipients**: one message sealed to 1 to 64 recipients, with the content key wrapped per recipient and the signed recipient list; `SealOptions.IncludeSender` so the sender can open their own messages on other devices; `OpenedMessage<T>.RecipientFingerprints`. **Done.** It changed the v1 format before any release of the messaging package, so the version byte is still `0x01`.
7. **Removing a recipient** ([#11](https://github.com/JTDev-Tech/BlazorCrypto/issues/11)): the presence mask, a signature and content associated data that leave out the stanzas, `SealedMessage.RemoveRecipient` / `WithoutRecipient` / `GetRecipientPresence` and `ISecureMessenger.RemoveRecipientAsync`. **Done.** This changed the v1 format again, after 0.2.0 shipped: messages sealed with 0.2.0 can't be opened by 0.3.0. The packages are pre-release (0.3.0-beta.1) while the format may still change.
8. **Disclosure** ([#13](https://github.com/JTDev-Tech/BlazorCrypto/issues/13)): `DiscloseAsync`, `OpenDisclosureAsync`, `SealedDisclosure`, `OpenedDisclosure<T>`, the package format, flag `0x01` for key messages, tests and a test vector (section 6.8). **Done.** It adds to the v1 format without changing ordinary messages.
9. **Recipient hints** ([#15](https://github.com/JTDev-Tech/BlazorCrypto/issues/15)): flag `0x02`, a 4-byte hint before each stanza from 4 more bytes of the key derivation, `SealOptions.RecipientHints`, tests and a test vector (section 6.2.1). **Done.** Messages without hints are unchanged.
10. **Key rotation** ([#16](https://github.com/JTDev-Tech/BlazorCrypto/issues/16)): rotatable identities (version 0x02) with a commitment to their next keys, the next keys in the password backup, `RotateAsync`, `RevokeAsync`, `VerifyRotationAsync`, `FollowRotationsAsync`, `RotationConflictException`, tests and test vectors (sections 4.1 and 4.2). **Done.** Fixed identities, messages and existing blobs are unchanged.

## 13. Open questions

- **Account recovery without the password**: a printed recovery key as a second way to unwrap the backup. Not in v1; a forgotten password means a new identity. Tracked in [#17](https://github.com/JTDev-Tech/BlazorCrypto/issues/17).
- **Rotating to another suite** (say, from P-256 to X25519/Ed25519): a rotatable identity's next keys are in its own suite. Moving suites needs a new identity and new safety numbers.
