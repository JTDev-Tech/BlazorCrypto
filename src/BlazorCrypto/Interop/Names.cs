namespace BlazorCrypto.Interop;

/// <summary>Converts between the C# enums and the Web Crypto strings.</summary>
internal static class Names
{
    private static readonly (KeyUsages Usage, string Name)[] UsageNames =
    [
        (KeyUsages.Encrypt, "encrypt"),
        (KeyUsages.Decrypt, "decrypt"),
        (KeyUsages.Sign, "sign"),
        (KeyUsages.Verify, "verify"),
        (KeyUsages.DeriveKey, "deriveKey"),
        (KeyUsages.DeriveBits, "deriveBits"),
        (KeyUsages.WrapKey, "wrapKey"),
        (KeyUsages.UnwrapKey, "unwrapKey"),
    ];

    private const KeyUsages AllUsages = (KeyUsages)0xFF;

    public static string[] ToNames(KeyUsages usages)
    {
        if ((usages & ~AllUsages) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(usages), usages, "Unknown key usage flags.");
        }

        var names = new List<string>(UsageNames.Length);
        foreach (var (usage, name) in UsageNames)
        {
            if ((usages & usage) != 0)
            {
                names.Add(name);
            }
        }

        return [.. names];
    }

    public static KeyUsages ParseUsage(string name)
    {
        foreach (var (usage, usageName) in UsageNames)
        {
            if (string.Equals(name, usageName, StringComparison.Ordinal))
            {
                return usage;
            }
        }

        return KeyUsages.None;
    }

    public static string ToName(KeyFormat format) => format switch
    {
        KeyFormat.Raw => "raw",
        KeyFormat.Pkcs8 => "pkcs8",
        KeyFormat.Spki => "spki",
        KeyFormat.Jwk => "jwk",
        _ => throw new ArgumentOutOfRangeException(nameof(format), format, "Unknown key format."),
    };

    public static string ToBinaryFormatName(KeyFormat format, string parameterName) => format == KeyFormat.Jwk
        ? throw new ArgumentException(
            $"{nameof(KeyFormat)}.{nameof(KeyFormat.Jwk)} is not a binary format; use the {nameof(JsonWebKey)} overload instead.",
            parameterName)
        : ToName(format);

    public static KeyType ParseKeyType(string? name) => name switch
    {
        "secret" => KeyType.Secret,
        "public" => KeyType.Public,
        "private" => KeyType.Private,
        _ => throw new WebCryptoException($"Unknown key type '{name}'."),
    };
}
