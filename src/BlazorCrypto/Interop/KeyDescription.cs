using System.Runtime.InteropServices.JavaScript;
using System.Text.Json;

namespace BlazorCrypto.Interop;

/// <summary>Reads the JSON produced by <c>describeKey</c> in blazorcrypto.js.</summary>
internal static class KeyDescription
{
    public static CryptoKey CreateKey(JSObject handle)
    {
        try
        {
            return Parse(handle, WebCryptoInterop.DescribeKey(handle));
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    public static CryptoKey Parse(JSObject? handle, string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;

        var type = Names.ParseKeyType(root.GetProperty("type").GetString());
        var extractable = root.GetProperty("extractable").GetBoolean();

        var usages = KeyUsages.None;
        foreach (var usage in root.GetProperty("usages").EnumerateArray())
        {
            usages |= Names.ParseUsage(usage.GetString() ?? string.Empty);
        }

        var algorithm = ParseAlgorithm(root.GetProperty("algorithm"));
        return new CryptoKey(handle, type, extractable, algorithm, usages);
    }

    private static KeyAlgorithm ParseAlgorithm(JsonElement element)
    {
        var name = element.GetProperty("name").GetString() ?? string.Empty;

        if (element.TryGetProperty("namedCurve", out var curve))
        {
            return new EcKeyAlgorithm(name, new NamedCurve(curve.GetString()!));
        }

        if (element.TryGetProperty("modulusLength", out var modulusLength))
        {
            var exponent = element.TryGetProperty("publicExponent", out var e) ? ReadBytes(e) : [];
            return element.TryGetProperty("hash", out var rsaHash)
                ? new RsaHashedKeyAlgorithm(name, modulusLength.GetInt32(), exponent, new DigestAlgorithm(rsaHash.GetString()!))
                : new RsaKeyAlgorithm(name, modulusLength.GetInt32(), exponent);
        }

        if (element.TryGetProperty("hash", out var hash))
        {
            var length = element.TryGetProperty("length", out var l) ? l.GetInt32() : 0;
            return new HmacKeyAlgorithm(name, new DigestAlgorithm(hash.GetString()!), length);
        }

        if (element.TryGetProperty("length", out var aesLength))
        {
            return new AesKeyAlgorithm(name, aesLength.GetInt32());
        }

        return new KeyAlgorithm(name);
    }

    private static byte[] ReadBytes(JsonElement array)
    {
        var bytes = new byte[array.GetArrayLength()];
        var i = 0;
        foreach (var item in array.EnumerateArray())
        {
            bytes[i++] = item.GetByte();
        }

        return bytes;
    }
}
