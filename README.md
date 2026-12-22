# BlazorCrypto

The browser's [Web Crypto API](https://www.w3.org/TR/WebCryptoAPI/) for **Blazor WebAssembly**, as a close to 1:1 C# mapping.

- `crypto.getRandomValues`, `crypto.randomUUID` and every `crypto.subtle` method.
- RSA-OAEP, RSA-PSS, RSASSA-PKCS1-v1_5, ECDSA, ECDH, **Ed25519**, **X25519**, AES-GCM/CBC/CTR/KW, HMAC, HKDF, PBKDF2 and SHA-1/256/384/512.
- Built on `[JSImport]` (`System.Runtime.InteropServices.JavaScript`): no JSON round-trips through `IJSRuntime`, and keys stay inside the browser as `CryptoKey` handles.
- One strongly typed class per Web Crypto parameter dictionary (`AesGcmParams`, `RsaHashedKeyGenParams`, `Pbkdf2Params`, …).
- Trimming and AOT compatible. Targets .NET 10 and .NET 11.

A companion package, **[BlazorCrypto.Messaging](src/BlazorCrypto.Messaging/README.md)**, builds end-to-end encrypted messaging on top of it: your own C# objects, from a line of text to a full-size photo, sealed to one or more recipients (the sender included, if they want to read their sent messages elsewhere) and signed by the sender, verifiably disclosable to a third party such as a moderator, with identities kept behind a PIN on the device and a password backup for other devices, and optionally rotatable to keys they committed to in advance.

## Install

```bash
dotnet add package BlazorCrypto
```

For end-to-end encrypted messaging (it brings in BlazorCrypto):

```bash
dotnet add package BlazorCrypto.Messaging
```

## Set up

In `Program.cs`:

```csharp
using BlazorCrypto;

builder.Services.AddWebCrypto();       // registers ICrypto and ISubtleCrypto

await Crypto.InitializeAsync();         // loads the JS module (needed for the synchronous members)
await builder.Build().RunAsync();
```

Then inject `ICrypto` (≈ `globalThis.crypto`) or `ISubtleCrypto` (≈ `crypto.subtle`). Without DI, use `Crypto.Default` and `Crypto.Default.Subtle`.

`ISubtleCrypto` methods load the module themselves, so `InitializeAsync` is only strictly required before `GetRandomValues` and `RandomUuid`, which are synchronous like their JavaScript counterparts.

## Examples

### AES-GCM

```csharp
@inject ICrypto Crypto

using var key = await Crypto.Subtle.GenerateKeyAsync(AesKeyGenParams.AesGcm(256), extractable: false, KeyUsages.Encrypt | KeyUsages.Decrypt);

var iv = new byte[12];
Crypto.GetRandomValues(iv);

var ciphertext = await Crypto.Subtle.EncryptAsync(new AesGcmParams(iv), key, Encoding.UTF8.GetBytes("hello"));
var plaintext  = await Crypto.Subtle.DecryptAsync(new AesGcmParams(iv), key, ciphertext);
```

The JavaScript equivalent, for comparison:

```js
const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
const iv = crypto.getRandomValues(new Uint8Array(12));
const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data);
```

### Password-based key derivation

```csharp
using var password = await subtle.ImportKeyAsync(KeyFormat.Raw, Encoding.UTF8.GetBytes(pw), NamedAlgorithm.Pbkdf2, false, KeyUsages.DeriveKey);

using var key = await subtle.DeriveKeyAsync(
    new Pbkdf2Params(DigestAlgorithm.Sha256, salt, iterations: 600_000),
    password,
    AesKeyGenParams.AesGcm(256),
    extractable: false,
    KeyUsages.Encrypt | KeyUsages.Decrypt);
```

### Signatures (Ed25519, ECDSA)

```csharp
using var pair = await subtle.GenerateKeyAsync(NamedAlgorithm.Ed25519, extractable: false, KeyUsages.Sign | KeyUsages.Verify);
var signature = await subtle.SignAsync(NamedAlgorithm.Ed25519, pair.PrivateKey, data);
bool valid = await subtle.VerifyAsync(NamedAlgorithm.Ed25519, pair.PublicKey, signature, data);

using var ec = await subtle.GenerateKeyAsync(EcKeyGenParams.Ecdsa(NamedCurve.P256), true, KeyUsages.Sign | KeyUsages.Verify);
var sig = await subtle.SignAsync(new EcdsaParams(DigestAlgorithm.Sha256), ec.PrivateKey, data);
JsonWebKey publicJwk = await subtle.ExportJwkAsync(ec.PublicKey);
```

### Key agreement (ECDH, X25519)

```csharp
var shared = await subtle.DeriveBitsAsync(new EcdhKeyDeriveParams(theirPublicKey), myPrivateKey, length: null);
var shared25519 = await subtle.DeriveBitsAsync(EcdhKeyDeriveParams.X25519(theirPublicKey), myPrivateKey, length: null);
```

### Hashing, random values

```csharp
byte[] hash = await subtle.DigestAsync(DigestAlgorithm.Sha256, data);

Span<byte> nonce = stackalloc byte[16];
crypto.GetRandomValues(nonce);
Guid id = crypto.RandomUuid();
```

See [`samples/BlazorCrypto.Sample`](samples/BlazorCrypto.Sample) for a runnable app.

## How the API maps to Web Crypto

| JavaScript | C# |
| --- | --- |
| `crypto.getRandomValues(typedArray)` | `ICrypto.GetRandomValues(Span<byte>)` |
| `crypto.randomUUID()` | `ICrypto.RandomUuid()` → `Guid` |
| `crypto.subtle.encrypt / decrypt` | `EncryptAsync / DecryptAsync` → `byte[]` |
| `crypto.subtle.sign / verify` | `SignAsync` → `byte[]`, `VerifyAsync` → `bool` |
| `crypto.subtle.digest` | `DigestAsync(DigestAlgorithm, …)` |
| `crypto.subtle.generateKey` | `GenerateKeyAsync` → `CryptoKey` (secret keys) or `CryptoKeyPair` (key pairs) |
| `crypto.subtle.deriveKey / deriveBits` | `DeriveKeyAsync / DeriveBitsAsync` |
| `crypto.subtle.importKey("raw"\|"pkcs8"\|"spki", …)` | `ImportKeyAsync(KeyFormat, ReadOnlyMemory<byte>, …)` |
| `crypto.subtle.importKey("jwk", …)` | `ImportKeyAsync(JsonWebKey, …)` |
| `crypto.subtle.exportKey("raw"\|"pkcs8"\|"spki", key)` | `ExportKeyAsync(KeyFormat, key)` |
| `crypto.subtle.exportKey("jwk", key)` | `ExportJwkAsync(key)` → `JsonWebKey` |
| `crypto.subtle.wrapKey / unwrapKey` | `WrapKeyAsync / UnwrapKeyAsync` (all four formats) |
| `CryptoKey` (`type`, `extractable`, `algorithm`, `usages`) | `CryptoKey` (`Type`, `Extractable`, `Algorithm`, `Usages`) |
| `["encrypt", "decrypt"]` | `KeyUsages.Encrypt \| KeyUsages.Decrypt` |
| `{ name: "HMAC" }` and other name-only algorithms | `NamedAlgorithm.Hmac`, `NamedAlgorithm.Ed25519`, … |
| `{ name: "AES-GCM", iv, additionalData, tagLength }` | `new AesGcmParams(iv) { AdditionalData = …, TagLength = … }` |
| `DOMException` (`OperationError`, …) | `WebCryptoException` (a `CryptographicException`) with `Name` |

### Algorithm parameters

Each Web Crypto dictionary has a class of the same name. Required members are constructor parameters and optional ones are `init` properties. Factory methods cover the dictionaries that are shared by several algorithms:

| Operation | Parameters |
| --- | --- |
| encrypt / decrypt | `AesGcmParams`, `AesCbcParams`, `AesCtrParams`, `RsaOaepParams` |
| sign / verify | `NamedAlgorithm.Hmac`, `NamedAlgorithm.RsaSsaPkcs1V15`, `NamedAlgorithm.Ed25519`, `RsaPssParams`, `EcdsaParams` |
| generateKey (secret) | `AesKeyGenParams.AesGcm(256)` …, `HmacKeyGenParams` |
| generateKey (pair) | `RsaHashedKeyGenParams.RsaOaep(2048, DigestAlgorithm.Sha256)` …, `EcKeyGenParams.Ecdsa(NamedCurve.P256)` …, `NamedAlgorithm.Ed25519`, `NamedAlgorithm.X25519` |
| deriveKey / deriveBits | `EcdhKeyDeriveParams` (and `.X25519(…)`), `HkdfParams`, `Pbkdf2Params` |
| deriveKey `derivedKeyType` | `AesKeyGenParams`, `HmacImportParams` |
| importKey / unwrapKey | `RsaHashedImportParams`, `EcKeyImportParams`, `HmacImportParams`, `NamedAlgorithm.AesGcm` / `.Pbkdf2` / `.Hkdf` / `.Ed25519` / `.X25519` … |
| wrapKey / unwrapKey | `NamedAlgorithm.AesKw` or any encrypt parameters |

Marker interfaces (`IEncryptAlgorithm`, `ISignAlgorithm`, `IKeyPairGenAlgorithm`, …) make the compiler reject most mismatches, such as passing `Pbkdf2Params` to `EncryptAsync`. `NamedAlgorithm` stands for any `{ name }` dictionary, so it is accepted wherever a name-only algorithm can appear, and its public constructor lets you use algorithm names this library does not know yet. `DigestAlgorithm` and `NamedCurve` are extensible the same way, like `System.Security.Cryptography.HashAlgorithmName`.

### Where it departs from a literal mapping, and why

- **`Async` suffix, `Task<byte[]>` for `Promise<ArrayBuffer>`, `ReadOnlyMemory<byte>` for `BufferSource`.** These are the standard .NET conventions. A `byte[]` is copied into JavaScript once; a slice of an array is copied once more in .NET first.
- **`KeyUsages` is a `[Flags]` enum** rather than a `string[]`.
- **JWK has its own overloads** (`ImportKeyAsync(JsonWebKey, …)`, `ExportJwkAsync`), because one C# method can't return `byte[]` or `JsonWebKey` depending on an argument. `KeyFormat.Jwk` is still used for `WrapKeyAsync` / `UnwrapKeyAsync`.
- **`generateKey` has two overloads**, returning `CryptoKey` or `CryptoKeyPair` depending on the algorithm type.
- **`randomUUID` returns a `Guid`**; `ToString()` gives the same text JavaScript returns.
- **`CryptoKey` and `CryptoKeyPair` are `IDisposable`.** Disposing releases the handle to the browser key.
- **`CryptoKey.FromJSObject` / `ToJSObject`** convert to and from the JavaScript `CryptoKey` object, for keys you keep
  outside the library, such as non-extractable keys stored in IndexedDB. A key from `FromJSObject` owns the handle.
- **No `CancellationToken`s.** Web Crypto operations can't be cancelled.

## Browser support

Everything except Ed25519 and X25519 works in all browsers that run Blazor WebAssembly. Ed25519 and X25519 need Chrome/Edge 137+, Firefox 130+ or Safari 17+; other browsers throw a `WebCryptoException` with `Name == "NotSupportedError"`.

Web Crypto is only available in [secure contexts](https://developer.mozilla.org/docs/Web/Security/Secure_Contexts): HTTPS or `localhost`.

This library works in Blazor WebAssembly only. It does not work in Blazor Server or in the server-side prerendering of Blazor Web Apps, where there is no browser to call.

## Repository layout

| Path | |
| --- | --- |
| `src/BlazorCrypto` | The library (Razor class library; the JS shim is `wwwroot/blazorcrypto.js`). |
| `src/BlazorCrypto.Messaging` | End-to-end encrypted messaging library ([README](src/BlazorCrypto.Messaging/README.md), design: [`docs/messaging-design.md`](docs/messaging-design.md)). |
| `docs/test-vectors` | Fixed test vectors for the messaging format, and `generate.py`, the separate Python implementation that makes them. |
| `samples/BlazorCrypto.Sample` | Demo app, with Web Crypto demos and a two-party encrypted chat at `/chat`. Run with `dotnet run --project samples/BlazorCrypto.Sample`. |
| `tests/BlazorCrypto.Tests` | Unit tests for everything that does not need a browser. |
| `tests/BlazorCrypto.Messaging.Tests` | Unit tests for the messaging formats. |
| `tests/BlazorCrypto.BrowserTests.App` | A WebAssembly app with in-browser tests against real Web Crypto, including known-answer tests from the RFCs and the messaging test vectors. |
| `tests/BlazorCrypto.BrowserTests` | Publishes that app, serves it and runs it in headless Chromium with Playwright. |

## Building and testing

The libraries target .NET 10 and .NET 11, so building needs the .NET 11 SDK (see `global.json`). Running the tests for both frameworks also needs the .NET 10 runtime; each test project runs once per framework.

```bash
dotnet build
```

```bash
dotnet test --project tests/BlazorCrypto.Tests
dotnet test --project tests/BlazorCrypto.Messaging.Tests
```

The browser tests need Chromium. Install it once with Playwright:

```bash
pwsh tests/BlazorCrypto.BrowserTests/bin/Debug/net10.0/playwright.ps1 install chromium
```

Or point `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` at an existing Chromium or Chrome binary. Then:

```bash
dotnet test --project tests/BlazorCrypto.BrowserTests
```

## Releasing

Publishing a GitHub release runs [`release.yml`](.github/workflows/release.yml), which builds and tests, packs both packages (BlazorCrypto and BlazorCrypto.Messaging) with the release tag as the version (`v1.2.0`, `1.2.0` or `1.3.0-beta.1`), attaches the packages to the release and pushes them to nuget.org with [trusted publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing), so no API key is stored.

Both packages are pre-release for now: their formats and APIs may still change. To release:

1. Set `<Version>` in `src/BlazorCrypto/BlazorCrypto.csproj` and `src/BlazorCrypto.Messaging/BlazorCrypto.Messaging.csproj` to the new version, for example `0.3.0-beta.1`, and merge that.
2. Create a GitHub release with the tag `v` plus that version (`v0.3.0-beta.1`). Tick **Set as a pre-release** when the version has a suffix, and only then.

The workflow stops before publishing if the tag doesn't match `<Version>` in both projects, or if the pre-release checkbox and the tag's suffix disagree. NuGet lists a version without a suffix as stable, whatever the GitHub checkbox says.

One-time setup:

1. On nuget.org, add a trusted publishing policy for repository owner `JTDev-Tech`, repository `BlazorCrypto` and workflow file `release.yml`.
2. Add a `NUGET_USER` repository secret holding the nuget.org profile name (not email) that owns the policy.

## License

[MIT](LICENSE)
