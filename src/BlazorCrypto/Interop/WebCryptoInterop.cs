using System.Runtime.InteropServices.JavaScript;

namespace BlazorCrypto.Interop;

/// <summary>[JSImport] bindings to wwwroot/blazorcrypto.js.</summary>
internal static partial class WebCryptoInterop
{
    public const string ModuleName = "BlazorCrypto";

    // Resolved relative to the .NET runtime's own script, which lives in _framework/.
    public const string ModuleUrl = "../_content/BlazorCrypto/blazorcrypto.js";

    [JSImport("createObject", ModuleName)]
    public static partial JSObject CreateObject();

    [JSImport("toByteArray", ModuleName)]
    [return: JSMarshalAs<JSType.Array<JSType.Number>>]
    public static partial byte[] ToByteArray(JSObject uint8Array);

    [JSImport("describeKey", ModuleName)]
    public static partial string DescribeKey(JSObject key);

    [JSImport("getRandomValues", ModuleName)]
    public static partial void GetRandomValues([JSMarshalAs<JSType.MemoryView>] Span<byte> buffer);

    [JSImport("randomUUID", ModuleName)]
    public static partial string RandomUuid();

    [JSImport("encrypt", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> Encrypt(JSObject algorithm, JSObject key, [JSMarshalAs<JSType.Array<JSType.Number>>] byte[] data);

    [JSImport("decrypt", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> Decrypt(JSObject algorithm, JSObject key, [JSMarshalAs<JSType.Array<JSType.Number>>] byte[] data);

    [JSImport("sign", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> Sign(JSObject algorithm, JSObject key, [JSMarshalAs<JSType.Array<JSType.Number>>] byte[] data);

    [JSImport("verify", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Boolean>>]
    public static partial Task<bool> Verify(
        JSObject algorithm,
        JSObject key,
        [JSMarshalAs<JSType.Array<JSType.Number>>] byte[] signature,
        [JSMarshalAs<JSType.Array<JSType.Number>>] byte[] data);

    [JSImport("digest", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> Digest(string algorithm, [JSMarshalAs<JSType.Array<JSType.Number>>] byte[] data);

    [JSImport("generateKey", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> GenerateKey(
        JSObject algorithm,
        bool extractable,
        [JSMarshalAs<JSType.Array<JSType.String>>] string[] usages);

    [JSImport("deriveKey", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> DeriveKey(
        JSObject algorithm,
        JSObject baseKey,
        JSObject derivedKeyType,
        bool extractable,
        [JSMarshalAs<JSType.Array<JSType.String>>] string[] usages);

    [JSImport("deriveBits", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> DeriveBits(JSObject algorithm, JSObject baseKey, [JSMarshalAs<JSType.Number>] int? length);

    [JSImport("importKey", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> ImportKey(
        string format,
        [JSMarshalAs<JSType.Array<JSType.Number>>] byte[] keyData,
        JSObject algorithm,
        bool extractable,
        [JSMarshalAs<JSType.Array<JSType.String>>] string[] usages);

    [JSImport("importJwk", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> ImportJwk(
        string json,
        JSObject algorithm,
        bool extractable,
        [JSMarshalAs<JSType.Array<JSType.String>>] string[] usages);

    [JSImport("exportKey", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> ExportKey(string format, JSObject key);

    [JSImport("exportJwk", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.String>>]
    public static partial Task<string> ExportJwk(JSObject key);

    [JSImport("wrapKey", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> WrapKey(string format, JSObject key, JSObject wrappingKey, JSObject wrapAlgorithm);

    [JSImport("unwrapKey", ModuleName)]
    [return: JSMarshalAs<JSType.Promise<JSType.Object>>]
    public static partial Task<JSObject> UnwrapKey(
        string format,
        [JSMarshalAs<JSType.Array<JSType.Number>>] byte[] wrappedKey,
        JSObject unwrappingKey,
        JSObject unwrapAlgorithm,
        JSObject unwrappedKeyAlgorithm,
        bool extractable,
        [JSMarshalAs<JSType.Array<JSType.String>>] string[] usages);
}
