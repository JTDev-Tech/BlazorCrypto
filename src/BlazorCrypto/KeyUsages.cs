namespace BlazorCrypto;

/// <summary>
/// The operations a <see cref="CryptoKey"/> may be used for. Mirrors the Web Crypto <c>KeyUsage</c>
/// enumeration; because a key has a set of usages this is modeled as a flags enum.
/// </summary>
[Flags]
public enum KeyUsages
{
    /// <summary>No usages.</summary>
    None = 0,

    /// <summary><c>"encrypt"</c></summary>
    Encrypt = 1 << 0,

    /// <summary><c>"decrypt"</c></summary>
    Decrypt = 1 << 1,

    /// <summary><c>"sign"</c></summary>
    Sign = 1 << 2,

    /// <summary><c>"verify"</c></summary>
    Verify = 1 << 3,

    /// <summary><c>"deriveKey"</c></summary>
    DeriveKey = 1 << 4,

    /// <summary><c>"deriveBits"</c></summary>
    DeriveBits = 1 << 5,

    /// <summary><c>"wrapKey"</c></summary>
    WrapKey = 1 << 6,

    /// <summary><c>"unwrapKey"</c></summary>
    UnwrapKey = 1 << 7,
}
