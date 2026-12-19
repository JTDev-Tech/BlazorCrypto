using BlazorCrypto.Messaging;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Registers BlazorCrypto.Messaging with dependency injection.</summary>
public static class SecureMessagingServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ISecureMessenger"/> as a singleton, and the options. Also call <c>services.AddWebCrypto()</c>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Optional configuration of <see cref="SecureMessagingOptions"/>.</param>
    /// <param name="configureProtection">Optional configuration of <see cref="BlazorCrypto.Messaging.Protection.IdentityProtectionOptions"/>.</param>
    /// <returns><paramref name="services"/>, for chaining.</returns>
    public static IServiceCollection AddSecureMessaging(
        this IServiceCollection services,
        Action<SecureMessagingOptions>? configure = null,
        Action<BlazorCrypto.Messaging.Protection.IdentityProtectionOptions>? configureProtection = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddOptions<SecureMessagingOptions>();
        if (configure is not null)
        {
            services.Configure(configure);
        }

        services.AddOptions<BlazorCrypto.Messaging.Protection.IdentityProtectionOptions>();
        if (configureProtection is not null)
        {
            services.Configure(configureProtection);
        }

        // IIdentityProtector and IDeviceKeyStore are registered here once key protection is implemented (milestone 3).
        services.TryAddSingleton<ISecureMessenger, SecureMessenger>();
        return services;
    }
}
