namespace BlazorCrypto.Tests;

/// <summary>Records what an <see cref="Algorithm"/> writes, in place of a JavaScript object.</summary>
internal sealed class RecordingWriter : IAlgorithmWriter
{
    public Dictionary<string, object> Members { get; } = [];

    public static Dictionary<string, object> Write(Algorithm algorithm)
    {
        var writer = new RecordingWriter();
        algorithm.WriteTo(writer);
        return writer.Members;
    }

    public void Write(string name, string value) => Add(name, value);

    public void Write(string name, int value) => Add(name, value);

    public void Write(string name, ReadOnlyMemory<byte> value) => Add(name, value.ToArray());

    public void Write(string name, CryptoKey value) => Add(name, value);

    private void Add(string name, object value) => Assert.True(Members.TryAdd(name, value), $"Member '{name}' was written twice.");
}
