using System.Runtime.InteropServices.JavaScript;
using BlazorCrypto.Interop;

namespace BlazorCrypto;

/// <summary>The browser's <c>crypto.subtle</c>. Get it from <see cref="Crypto.Subtle"/> or dependency injection.</summary>
public sealed class SubtleCrypto : ISubtleCrypto
{
    internal SubtleCrypto()
    {
    }

    /// <inheritdoc/>
    public Task<byte[]> EncryptAsync(IEncryptAlgorithm algorithm, CryptoKey key, ReadOnlyMemory<byte> data)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentNullException.ThrowIfNull(key);
        return RunBytesAsync(() =>
        {
            using var alg = JSObjectAlgorithmWriter.Create(algorithm, nameof(algorithm));
            return WebCryptoInterop.Encrypt(alg, key.Handle, Bytes.ToArray(data));
        });
    }

    /// <inheritdoc/>
    public Task<byte[]> DecryptAsync(IEncryptAlgorithm algorithm, CryptoKey key, ReadOnlyMemory<byte> data)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentNullException.ThrowIfNull(key);
        return RunBytesAsync(() =>
        {
            using var alg = JSObjectAlgorithmWriter.Create(algorithm, nameof(algorithm));
            return WebCryptoInterop.Decrypt(alg, key.Handle, Bytes.ToArray(data));
        });
    }

    /// <inheritdoc/>
    public Task<byte[]> SignAsync(ISignAlgorithm algorithm, CryptoKey key, ReadOnlyMemory<byte> data)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentNullException.ThrowIfNull(key);
        return RunBytesAsync(() =>
        {
            using var alg = JSObjectAlgorithmWriter.Create(algorithm, nameof(algorithm));
            return WebCryptoInterop.Sign(alg, key.Handle, Bytes.ToArray(data));
        });
    }

    /// <inheritdoc/>
    public Task<bool> VerifyAsync(ISignAlgorithm algorithm, CryptoKey key, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> data)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentNullException.ThrowIfNull(key);
        return RunAsync(() =>
        {
            using var alg = JSObjectAlgorithmWriter.Create(algorithm, nameof(algorithm));
            return WebCryptoInterop.Verify(alg, key.Handle, Bytes.ToArray(signature), Bytes.ToArray(data));
        });
    }

    /// <inheritdoc/>
    public Task<byte[]> DigestAsync(DigestAlgorithm algorithm, ReadOnlyMemory<byte> data)
    {
        var name = algorithm.Name ?? throw new ArgumentException("A default DigestAlgorithm has no name.", nameof(algorithm));
        return RunBytesAsync(() => WebCryptoInterop.Digest(name, Bytes.ToArray(data)));
    }

    /// <inheritdoc/>
    public Task<CryptoKey> GenerateKeyAsync(ISecretKeyGenAlgorithm algorithm, bool extractable, KeyUsages keyUsages)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        var usages = Names.ToNames(keyUsages);
        return RunKeyAsync(() =>
        {
            using var alg = JSObjectAlgorithmWriter.Create(algorithm, nameof(algorithm));
            return WebCryptoInterop.GenerateKey(alg, extractable, usages);
        });
    }

    /// <inheritdoc/>
    public async Task<CryptoKeyPair> GenerateKeyAsync(IKeyPairGenAlgorithm algorithm, bool extractable, KeyUsages keyUsages)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        var usages = Names.ToNames(keyUsages);
        using var pair = await RunAsync(() =>
        {
            using var alg = JSObjectAlgorithmWriter.Create(algorithm, nameof(algorithm));
            return WebCryptoInterop.GenerateKey(alg, extractable, usages);
        }).ConfigureAwait(false);

        var publicKey = KeyDescription.CreateKey(pair.GetPropertyAsJSObject("publicKey")
            ?? throw new WebCryptoException("generateKey did not return a key pair."));
        try
        {
            var privateKey = KeyDescription.CreateKey(pair.GetPropertyAsJSObject("privateKey")
                ?? throw new WebCryptoException("generateKey did not return a key pair."));
            return new CryptoKeyPair(publicKey, privateKey);
        }
        catch
        {
            publicKey.Dispose();
            throw;
        }
    }

    /// <inheritdoc/>
    public Task<CryptoKey> DeriveKeyAsync(IKeyDeriveAlgorithm algorithm, CryptoKey baseKey, IDerivedKeyAlgorithm derivedKeyType, bool extractable, KeyUsages keyUsages)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentNullException.ThrowIfNull(baseKey);
        ArgumentNullException.ThrowIfNull(derivedKeyType);
        var usages = Names.ToNames(keyUsages);
        return RunKeyAsync(() =>
        {
            using var alg = JSObjectAlgorithmWriter.Create(algorithm, nameof(algorithm));
            using var derivedAlg = JSObjectAlgorithmWriter.Create(derivedKeyType, nameof(derivedKeyType));
            return WebCryptoInterop.DeriveKey(alg, baseKey.Handle, derivedAlg, extractable, usages);
        });
    }

    /// <inheritdoc/>
    public Task<byte[]> DeriveBitsAsync(IKeyDeriveAlgorithm algorithm, CryptoKey baseKey, int? length)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentNullException.ThrowIfNull(baseKey);
        if (length is < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), length, "The length must not be negative.");
        }

        return RunBytesAsync(() =>
        {
            using var alg = JSObjectAlgorithmWriter.Create(algorithm, nameof(algorithm));
            return WebCryptoInterop.DeriveBits(alg, baseKey.Handle, length);
        });
    }

    /// <inheritdoc/>
    public Task<CryptoKey> ImportKeyAsync(KeyFormat format, ReadOnlyMemory<byte> keyData, IKeyImportAlgorithm algorithm, bool extractable, KeyUsages keyUsages)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        var formatName = Names.ToBinaryFormatName(format, nameof(format));
        var usages = Names.ToNames(keyUsages);
        return RunKeyAsync(() =>
        {
            using var alg = JSObjectAlgorithmWriter.Create(algorithm, nameof(algorithm));
            return WebCryptoInterop.ImportKey(formatName, Bytes.ToArray(keyData), alg, extractable, usages);
        });
    }

    /// <inheritdoc/>
    public Task<CryptoKey> ImportKeyAsync(JsonWebKey keyData, IKeyImportAlgorithm algorithm, bool extractable, KeyUsages keyUsages)
    {
        ArgumentNullException.ThrowIfNull(keyData);
        ArgumentNullException.ThrowIfNull(algorithm);
        var json = keyData.ToJson();
        var usages = Names.ToNames(keyUsages);
        return RunKeyAsync(() =>
        {
            using var alg = JSObjectAlgorithmWriter.Create(algorithm, nameof(algorithm));
            return WebCryptoInterop.ImportJwk(json, alg, extractable, usages);
        });
    }

    /// <inheritdoc/>
    public Task<byte[]> ExportKeyAsync(KeyFormat format, CryptoKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var formatName = Names.ToBinaryFormatName(format, nameof(format));
        return RunBytesAsync(() => WebCryptoInterop.ExportKey(formatName, key.Handle));
    }

    /// <inheritdoc/>
    public async Task<JsonWebKey> ExportJwkAsync(CryptoKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var json = await RunAsync(() => WebCryptoInterop.ExportJwk(key.Handle)).ConfigureAwait(false);
        return JsonWebKey.FromJson(json);
    }

    /// <inheritdoc/>
    public Task<byte[]> WrapKeyAsync(KeyFormat format, CryptoKey key, CryptoKey wrappingKey, IWrapAlgorithm wrapAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(wrappingKey);
        ArgumentNullException.ThrowIfNull(wrapAlgorithm);
        var formatName = Names.ToName(format);
        return RunBytesAsync(() =>
        {
            using var alg = JSObjectAlgorithmWriter.Create(wrapAlgorithm, nameof(wrapAlgorithm));
            return WebCryptoInterop.WrapKey(formatName, key.Handle, wrappingKey.Handle, alg);
        });
    }

    /// <inheritdoc/>
    public Task<CryptoKey> UnwrapKeyAsync(
        KeyFormat format,
        ReadOnlyMemory<byte> wrappedKey,
        CryptoKey unwrappingKey,
        IWrapAlgorithm unwrapAlgorithm,
        IKeyImportAlgorithm unwrappedKeyAlgorithm,
        bool extractable,
        KeyUsages keyUsages)
    {
        ArgumentNullException.ThrowIfNull(unwrappingKey);
        ArgumentNullException.ThrowIfNull(unwrapAlgorithm);
        ArgumentNullException.ThrowIfNull(unwrappedKeyAlgorithm);
        var formatName = Names.ToName(format);
        var usages = Names.ToNames(keyUsages);
        return RunKeyAsync(() =>
        {
            using var unwrapAlg = JSObjectAlgorithmWriter.Create(unwrapAlgorithm, nameof(unwrapAlgorithm));
            using var keyAlg = JSObjectAlgorithmWriter.Create(unwrappedKeyAlgorithm, nameof(unwrappedKeyAlgorithm));
            return WebCryptoInterop.UnwrapKey(formatName, Bytes.ToArray(wrappedKey), unwrappingKey.Handle, unwrapAlg, keyAlg, extractable, usages);
        });
    }

    // The JSObject arguments are disposed as soon as the call has started: JavaScript keeps its own
    // references to them for as long as the operation runs.
    private static async Task<T> RunAsync<T>(Func<Task<T>> operation)
    {
        await Crypto.InitializeAsync().ConfigureAwait(false);
        try
        {
            return await operation().ConfigureAwait(false);
        }
        catch (JSException ex)
        {
            throw WebCryptoException.FromJavaScriptMessage(ex.Message, ex);
        }
    }

    private static async Task<byte[]> RunBytesAsync(Func<Task<JSObject>> operation)
    {
        using var result = await RunAsync(operation).ConfigureAwait(false);
        return WebCryptoInterop.ToByteArray(result);
    }

    private static async Task<CryptoKey> RunKeyAsync(Func<Task<JSObject>> operation)
    {
        var handle = await RunAsync(operation).ConfigureAwait(false);
        return KeyDescription.CreateKey(handle);
    }
}
