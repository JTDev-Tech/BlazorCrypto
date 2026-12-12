using BlazorCrypto;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Registers BlazorCrypto with dependency injection.</summary>
public static class WebCryptoServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ICrypto"/> and <see cref="ISubtleCrypto"/> as singletons.
    /// Also call <c>await Crypto.InitializeAsync()</c> at startup to use the synchronous <see cref="ICrypto"/> members.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <returns><paramref name="services"/>, for chaining.</returns>
    public static IServiceCollection AddWebCrypto(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<ICrypto>(Crypto.Default);
        services.AddSingleton<ISubtleCrypto>(Crypto.Default.Subtle);
        return services;
    }
}
