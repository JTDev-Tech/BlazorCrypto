using System.Runtime.InteropServices.JavaScript;

namespace BlazorCrypto;

/// <summary>
/// A key held by the browser. Mirrors the Web Crypto <c>CryptoKey</c> interface.
/// </summary>
/// <remarks>
/// The key material stays inside the browser; this object holds a handle to it. Dispose the key
/// once you are done with it to release the handle. A disposed key can no longer be used.
/// </remarks>
public sealed class CryptoKey : IDisposable
{
    private JSObject? handle;

    internal CryptoKey(JSObject? handle, KeyType type, bool extractable, KeyAlgorithm algorithm, KeyUsages usages)
    {
        this.handle = handle;
        Type = type;
        Extractable = extractable;
        Algorithm = algorithm;
        Usages = usages;
    }

    /// <summary>Whether this is a secret, public or private key (<c>type</c>).</summary>
    public KeyType Type { get; }

    /// <summary>Whether the key material can be exported or wrapped (<c>extractable</c>).</summary>
    public bool Extractable { get; }

    /// <summary>
    /// The algorithm the key is for and its parameters (<c>algorithm</c>). Check for the derived types
    /// <see cref="AesKeyAlgorithm"/>, <see cref="HmacKeyAlgorithm"/>, <see cref="RsaHashedKeyAlgorithm"/>
    /// and <see cref="EcKeyAlgorithm"/> to read them.
    /// </summary>
    public KeyAlgorithm Algorithm { get; }

    /// <summary>The operations the key may be used for (<c>usages</c>).</summary>
    public KeyUsages Usages { get; }

    /// <summary>Whether <see cref="Dispose"/> has been called.</summary>
    public bool IsDisposed => handle is null;

    internal JSObject Handle => handle ?? throw new ObjectDisposedException(nameof(CryptoKey));

    /// <summary>
    /// Wraps a JavaScript <c>CryptoKey</c> object obtained outside this library, for example one loaded from IndexedDB.
    /// </summary>
    /// <param name="key">The JavaScript <c>CryptoKey</c>. The new <see cref="CryptoKey"/> owns it: disposing the key disposes it.</param>
    /// <exception cref="ArgumentException"><paramref name="key"/> is not a JavaScript <c>CryptoKey</c>.</exception>
    /// <exception cref="InvalidOperationException"><see cref="Crypto.InitializeAsync"/> has not completed.</exception>
    public static CryptoKey FromJSObject(JSObject key)
    {
        ArgumentNullException.ThrowIfNull(key);
        ObjectDisposedException.ThrowIf(key.IsDisposed, key);
        if (!Crypto.IsInitialized)
        {
            throw new InvalidOperationException(
                $"BlazorCrypto is not initialized. Call 'await {nameof(Crypto)}.{nameof(Crypto.InitializeAsync)}()' once at startup before using synchronous members.");
        }

        string description;
        try
        {
            description = Interop.WebCryptoInterop.DescribeKey(key);
        }
        catch (JSException ex)
        {
            throw new ArgumentException("The object is not a JavaScript CryptoKey.", nameof(key), ex);
        }

        return Interop.KeyDescription.Parse(key, description);
    }

    /// <summary>
    /// The JavaScript <c>CryptoKey</c> object, for example to store it in IndexedDB. It belongs to this key: don't
    /// dispose it, and don't use it after this key is disposed.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public JSObject ToJSObject() => Handle;

    /// <summary>Releases the handle to the browser key.</summary>
    public void Dispose()
    {
        handle?.Dispose();
        handle = null;
    }

    /// <inheritdoc/>
    public override string ToString() => $"CryptoKey {{ type: {Type}, algorithm: {Algorithm.Name}, usages: {Usages} }}";
}
