using System.Buffers;

namespace BlazorCrypto.Messaging.Internal;

/// <summary>
/// An <see cref="ArrayBufferWriter{T}"/> that refuses to grow past a limit, so an oversized message is rejected
/// while it is serialized rather than after it has been written out in full.
/// </summary>
/// <remarks>
/// The limit applies to the bytes written. Buffer requests get a looser bound, because serializers ask for their
/// worst case up front: <see cref="System.Text.Json.Utf8JsonWriter"/> requests up to 6 bytes per character of a
/// string it may need to escape, even when the string is plain ASCII. A request beyond 6 times the limit (plus
/// room for property names) can only be for content that cannot fit, so it is refused without allocating.
/// </remarks>
internal sealed class LimitedBufferWriter(int limit) : IBufferWriter<byte>
{
    private const int MaxExpansion = 6;
    private const int HintSlack = 64 * 1024;

    private readonly ArrayBufferWriter<byte> inner = new();
    private readonly long hintLimit = ((long)limit * MaxExpansion) + HintSlack;

    public int WrittenCount => inner.WrittenCount;

    public ReadOnlySpan<byte> WrittenSpan => inner.WrittenSpan;

    public void Advance(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if ((long)inner.WrittenCount + count > limit)
        {
            throw TooLarge();
        }

        inner.Advance(count);
    }

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        EnsureHintWithinLimit(sizeHint);
        return inner.GetMemory(sizeHint);
    }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        EnsureHintWithinLimit(sizeHint);
        return inner.GetSpan(sizeHint);
    }

    /// <summary>Zeroes the written content.</summary>
    public void Clear() => inner.Clear();

    private void EnsureHintWithinLimit(int sizeHint)
    {
        if ((long)inner.WrittenCount + Math.Max(sizeHint, 0) > hintLimit)
        {
            throw TooLarge();
        }
    }

    private MessageFormatException TooLarge() =>
        new($"The serialized message is larger than the maximum message size allows ({limit} bytes of content).");
}
