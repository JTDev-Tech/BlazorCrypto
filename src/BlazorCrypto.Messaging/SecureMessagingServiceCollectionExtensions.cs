using BlazorCrypto.Messaging;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Registers BlazorCrypto.Messaging with dependency injection.</summary>
public static class SecureMessagingServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ISecureMessenger"/> as a singleton. Also call <c>services.AddWebCrypto()</c>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Optional configuration of <see cref="SecureMessagingOptions"/>.</param>
    /// <returns><paramref name="services"/>, for chaining.</returns>
    public static IServiceCollection AddSecureMessaging(this IServiceCollection services, Action<SecureMessagingOptions>? configure = null) =>
        throw new NotImplementedException();
}
