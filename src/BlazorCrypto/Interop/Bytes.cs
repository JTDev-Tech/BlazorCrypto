using System.Runtime.InteropServices;

namespace BlazorCrypto.Interop;

internal static class Bytes
{
    /// <summary>
    /// Gets a byte[] holding exactly <paramref name="memory"/>, without copying when it already wraps a whole array.
    /// The array is only read (and copied into JavaScript) by the interop layer.
    /// </summary>
    public static byte[] ToArray(ReadOnlyMemory<byte> memory)
    {
        if (MemoryMarshal.TryGetArray(memory, out var segment)
            && segment.Array is { } array
            && segment.Offset == 0
            && segment.Count == array.Length)
        {
            return array;
        }

        return memory.ToArray();
    }
}
