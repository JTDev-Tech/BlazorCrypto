namespace BlazorCrypto;

/// <summary>The type of a <see cref="CryptoKey"/>. Mirrors the Web Crypto <c>KeyType</c> enumeration.</summary>
public enum KeyType
{
    /// <summary><c>"secret"</c>: a symmetric key.</summary>
    Secret,

    /// <summary><c>"public"</c>: the public half of an asymmetric key pair.</summary>
    Public,

    /// <summary><c>"private"</c>: the private half of an asymmetric key pair.</summary>
    Private,
}
