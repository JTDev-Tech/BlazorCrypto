using System.Text.Json;
using System.Text.Json.Serialization;

namespace BlazorCrypto;

/// <summary>
/// A JSON Web Key (RFC 7517), as imported and exported by Web Crypto. Mirrors the Web Crypto
/// <c>JsonWebKey</c> dictionary. Binary members are base64url strings, as in the JSON.
/// </summary>
public sealed class JsonWebKey
{
    /// <summary>The key type, e.g. <c>"oct"</c>, <c>"RSA"</c>, <c>"EC"</c> or <c>"OKP"</c> (<c>kty</c>).</summary>
    [JsonPropertyName("kty")]
    public string? Kty { get; set; }

    /// <summary>The intended use, <c>"sig"</c> or <c>"enc"</c> (<c>use</c>).</summary>
    [JsonPropertyName("use")]
    public string? Use { get; set; }

    /// <summary>The permitted operations, using Web Crypto usage names (<c>key_ops</c>).</summary>
    [JsonPropertyName("key_ops")]
    public IList<string>? KeyOps { get; set; }

    /// <summary>The JOSE algorithm name, e.g. <c>"A256GCM"</c> or <c>"ES256"</c> (<c>alg</c>).</summary>
    [JsonPropertyName("alg")]
    public string? Alg { get; set; }

    /// <summary>Whether the key is extractable (<c>ext</c>).</summary>
    [JsonPropertyName("ext")]
    public bool? Ext { get; set; }

    /// <summary>The curve, e.g. <c>"P-256"</c> or <c>"Ed25519"</c> (<c>crv</c>).</summary>
    [JsonPropertyName("crv")]
    public string? Crv { get; set; }

    /// <summary>The x coordinate or OKP public key (<c>x</c>).</summary>
    [JsonPropertyName("x")]
    public string? X { get; set; }

    /// <summary>The y coordinate (<c>y</c>).</summary>
    [JsonPropertyName("y")]
    public string? Y { get; set; }

    /// <summary>The private exponent or EC/OKP private key (<c>d</c>).</summary>
    [JsonPropertyName("d")]
    public string? D { get; set; }

    /// <summary>The RSA modulus (<c>n</c>).</summary>
    [JsonPropertyName("n")]
    public string? N { get; set; }

    /// <summary>The RSA public exponent (<c>e</c>).</summary>
    [JsonPropertyName("e")]
    public string? E { get; set; }

    /// <summary>The RSA first prime factor (<c>p</c>).</summary>
    [JsonPropertyName("p")]
    public string? P { get; set; }

    /// <summary>The RSA second prime factor (<c>q</c>).</summary>
    [JsonPropertyName("q")]
    public string? Q { get; set; }

    /// <summary>The RSA first factor CRT exponent (<c>dp</c>).</summary>
    [JsonPropertyName("dp")]
    public string? Dp { get; set; }

    /// <summary>The RSA second factor CRT exponent (<c>dq</c>).</summary>
    [JsonPropertyName("dq")]
    public string? Dq { get; set; }

    /// <summary>The RSA first CRT coefficient (<c>qi</c>).</summary>
    [JsonPropertyName("qi")]
    public string? Qi { get; set; }

    /// <summary>Additional RSA prime information (<c>oth</c>).</summary>
    [JsonPropertyName("oth")]
    public IList<RsaOtherPrimesInfo>? Oth { get; set; }

    /// <summary>The symmetric key value (<c>k</c>).</summary>
    [JsonPropertyName("k")]
    public string? K { get; set; }

    /// <summary>Members not defined above (for example <c>kid</c>), kept so they round-trip.</summary>
    [JsonExtensionData]
    public IDictionary<string, JsonElement>? AdditionalMembers { get; set; }

    /// <summary>Serializes the key to its JSON form.</summary>
    public string ToJson() => JsonSerializer.Serialize(this, BlazorCryptoJsonContext.Default.JsonWebKey);

    /// <summary>Parses a key from its JSON form.</summary>
    /// <exception cref="JsonException">The JSON is invalid.</exception>
    public static JsonWebKey FromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        return JsonSerializer.Deserialize(json, BlazorCryptoJsonContext.Default.JsonWebKey)
            ?? throw new JsonException("The JSON value is null.");
    }
}

/// <summary>Information about an additional RSA prime. Mirrors the Web Crypto <c>RsaOtherPrimesInfo</c> dictionary.</summary>
public sealed class RsaOtherPrimesInfo
{
    /// <summary>The prime factor (<c>r</c>).</summary>
    [JsonPropertyName("r")]
    public string? R { get; set; }

    /// <summary>The factor CRT exponent (<c>d</c>).</summary>
    [JsonPropertyName("d")]
    public string? D { get; set; }

    /// <summary>The factor CRT coefficient (<c>t</c>).</summary>
    [JsonPropertyName("t")]
    public string? T { get; set; }
}

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(JsonWebKey))]
internal sealed partial class BlazorCryptoJsonContext : JsonSerializerContext;
