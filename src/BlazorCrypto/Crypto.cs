using System.Runtime.InteropServices.JavaScript;
using BlazorCrypto.Interop;

namespace BlazorCrypto;

/// <summary>
/// The browser's <c>globalThis.crypto</c>. Use <see cref="Default"/>, or inject <see cref="ICrypto"/> after
/// calling <c>services.AddWebCrypto()</c>.
/// </summary>
/// <remarks>
/// The library loads a small JavaScript module before its first call. <see cref="ISubtleCrypto"/> methods
/// load it themselves, but the synchronous <see cref="GetRandomValues"/> and <see cref="RandomUuid"/> cannot,
/// so call <c>await Crypto.InitializeAsync()</c> once at startup (for example in <c>Program.cs</c>) before using them.
/// </remarks>
public sealed class Crypto : ICrypto
{
    private static readonly Lock InitializeLock = new();
    private static Task? initializeTask;
    private static volatile bool initialized;

    private Crypto()
    {
    }

    /// <summary>The single instance.</summary>
    public static Crypto Default { get; } = new();

    /// <summary>Whether <see cref="InitializeAsync"/> has completed.</summary>
    public static bool IsInitialized => initialized;

    /// <summary>The browser's <c>crypto.subtle</c>.</summary>
    public SubtleCrypto Subtle { get; } = new();

    ISubtleCrypto ICrypto.Subtle => Subtle;

    /// <summary>
    /// Loads the library's JavaScript module. Safe to call more than once; later calls return the same task.
    /// </summary>
    /// <exception cref="JSException">The module could not be loaded.</exception>
    public static Task InitializeAsync()
    {
        if (initialized)
        {
            return Task.CompletedTask;
        }

        lock (InitializeLock)
        {
            return initializeTask ??= LoadAsync();
        }

        static async Task LoadAsync()
        {
            try
            {
                await JSHost.ImportAsync(WebCryptoInterop.ModuleName, WebCryptoInterop.ModuleUrl).ConfigureAwait(false);
                initialized = true;
            }
            catch
            {
                // Allow a later call to retry.
                lock (InitializeLock)
                {
                    initializeTask = null;
                }

                throw;
            }
        }
    }

    /// <inheritdoc/>
    public void GetRandomValues(Span<byte> data)
    {
        EnsureInitialized();
        if (data.IsEmpty)
        {
            return;
        }

        try
        {
            WebCryptoInterop.GetRandomValues(data);
        }
        catch (JSException ex)
        {
            throw WebCryptoException.FromJavaScriptMessage(ex.Message, ex);
        }
    }

    /// <inheritdoc/>
    public Guid RandomUuid()
    {
        EnsureInitialized();
        try
        {
            return Guid.Parse(WebCryptoInterop.RandomUuid());
        }
        catch (JSException ex)
        {
            throw WebCryptoException.FromJavaScriptMessage(ex.Message, ex);
        }
    }

    private static void EnsureInitialized()
    {
        if (!initialized)
        {
            throw new InvalidOperationException(
                $"BlazorCrypto is not initialized. Call 'await {nameof(Crypto)}.{nameof(InitializeAsync)}()' once at startup before using synchronous members.");
        }
    }
}
