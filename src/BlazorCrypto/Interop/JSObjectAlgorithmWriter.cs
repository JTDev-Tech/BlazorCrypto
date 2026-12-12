using System.Runtime.InteropServices.JavaScript;

namespace BlazorCrypto.Interop;

/// <summary>Builds a JavaScript algorithm dictionary from an <see cref="Algorithm"/>.</summary>
internal sealed class JSObjectAlgorithmWriter(JSObject target) : IAlgorithmWriter
{
    public static JSObject Create(IAlgorithm algorithm, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(algorithm, parameterName);
        if (algorithm is not Algorithm concrete)
        {
            throw new ArgumentException(
                $"Algorithm parameters must be one of the BlazorCrypto types deriving from {nameof(Algorithm)}.",
                parameterName);
        }

        var obj = WebCryptoInterop.CreateObject();
        try
        {
            concrete.WriteTo(new JSObjectAlgorithmWriter(obj));
            return obj;
        }
        catch
        {
            obj.Dispose();
            throw;
        }
    }

    public void Write(string name, string value) => target.SetProperty(name, value);

    public void Write(string name, int value) => target.SetProperty(name, value);

    public void Write(string name, ReadOnlyMemory<byte> value) => target.SetProperty(name, Bytes.ToArray(value));

    public void Write(string name, CryptoKey value) => target.SetProperty(name, value.Handle);
}
