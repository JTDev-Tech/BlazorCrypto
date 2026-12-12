namespace BlazorCrypto.BrowserTests.App;

/// <summary>Minimal assertions for the in-browser tests.</summary>
internal static class Check
{
    public static void True(bool condition, string message)
    {
        if (!condition)
        {
            throw new CheckFailedException(message);
        }
    }

    public static void Equal<T>(T expected, T actual, string? what = null)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new CheckFailedException($"{what ?? "Value"}: expected <{expected}> but was <{actual}>.");
        }
    }

    public static void Hex(string expectedHex, ReadOnlyMemory<byte> actual, string? what = null) =>
        Equal(expectedHex.Replace(" ", "", StringComparison.Ordinal).ToLowerInvariant(), Convert.ToHexStringLower(actual.Span), what);

    public static void Bytes(ReadOnlyMemory<byte> expected, ReadOnlyMemory<byte> actual, string? what = null) =>
        Equal(Convert.ToHexStringLower(expected.Span), Convert.ToHexStringLower(actual.Span), what);

    public static async Task<TException> ThrowsAsync<TException>(Func<Task> action)
        where TException : Exception
    {
        try
        {
            await action();
        }
        catch (TException ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new CheckFailedException($"Expected {typeof(TException).Name} but got {ex.GetType().Name}: {ex.Message}");
        }

        throw new CheckFailedException($"Expected {typeof(TException).Name} but nothing was thrown.");
    }

    public static TException Throws<TException>(Action action)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new CheckFailedException($"Expected {typeof(TException).Name} but got {ex.GetType().Name}: {ex.Message}");
        }

        throw new CheckFailedException($"Expected {typeof(TException).Name} but nothing was thrown.");
    }

    public static async Task WebCryptoErrorAsync(string expectedName, Func<Task> action)
    {
        var ex = await ThrowsAsync<WebCryptoException>(action);
        Equal(expectedName, ex.Name, $"WebCryptoException.Name ({ex.Message})");
    }
}

internal sealed class CheckFailedException(string message) : Exception(message);
