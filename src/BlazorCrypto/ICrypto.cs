namespace BlazorCrypto;

/// <summary>
/// The browser's cryptography features. Mirrors the Web Crypto <c>Crypto</c> interface (<c>globalThis.crypto</c>).
/// </summary>
public interface ICrypto
{
    /// <summary>The low-level primitives (<c>subtle</c>).</summary>
    ISubtleCrypto Subtle { get; }

    /// <summary>Fills <paramref name="data"/> with cryptographically strong random bytes (<c>getRandomValues</c>).</summary>
    /// <param name="data">The buffer to fill, at most 65,536 bytes.</param>
    /// <exception cref="WebCryptoException">With <see cref="WebCryptoException.Name"/> <c>"QuotaExceededError"</c> when <paramref name="data"/> is larger than 65,536 bytes.</exception>
    /// <exception cref="InvalidOperationException"><see cref="Crypto.InitializeAsync"/> has not completed.</exception>
    void GetRandomValues(Span<byte> data);

    /// <summary>Generates a random version 4 UUID (<c>randomUUID</c>).</summary>
    /// <returns>The UUID. JavaScript returns it as a string; use <see cref="Guid.ToString()"/> for the same text.</returns>
    /// <exception cref="InvalidOperationException"><see cref="Crypto.InitializeAsync"/> has not completed.</exception>
    Guid RandomUuid();
}
