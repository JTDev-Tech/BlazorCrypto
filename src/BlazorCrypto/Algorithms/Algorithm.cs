namespace BlazorCrypto;

/// <summary>
/// Base type of every set of algorithm parameters. Mirrors the Web Crypto <c>Algorithm</c> dictionary.
/// </summary>
/// <remarks>
/// Only types in this library derive from <see cref="Algorithm"/>. The operation interfaces
/// (<see cref="IEncryptAlgorithm"/>, <see cref="ISignAlgorithm"/>, ...) say which operations each type can be passed to.
/// </remarks>
public abstract class Algorithm : IAlgorithm
{
    private protected Algorithm(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        Name = name;
    }

    /// <summary>The Web Crypto algorithm name, e.g. <c>"AES-GCM"</c>.</summary>
    public string Name { get; }

    /// <summary>Writes this algorithm's members to the JavaScript dictionary being built.</summary>
    internal virtual void WriteTo(IAlgorithmWriter writer) => writer.Write("name", Name);

    /// <inheritdoc/>
    public override string ToString() => Name;
}

/// <summary>Writes the members of an algorithm dictionary.</summary>
internal interface IAlgorithmWriter
{
    void Write(string name, string value);

    void Write(string name, int value);

    void Write(string name, ReadOnlyMemory<byte> value);

    void Write(string name, CryptoKey value);
}
