using BlazorCrypto.Messaging;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Registers BlazorCrypto.Messaging with dependency injection.</summary>
public static class SecureMessagingServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ISecureMessenger"/>, <see cref="BlazorCrypto.Messaging.Protection.IIdentityProtector"/> and
    /// <see cref="BlazorCrypto.Messaging.Protection.IDeviceKeyStore"/> (IndexedDB) as singletons.
    /// Also call <c>services.AddWebCrypto()</c>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Optional configuration of <see cref="SecureMessagingOptions"/>.</param>
    /// <param name="configureProtection">Optional configuration of <see cref="BlazorCrypto.Messaging.Protection.IdentityProtectionOptions"/>.</param>
    /// <returns><paramref name="services"/>, for chaining.</returns>
    public static IServiceCollection AddSecureMessaging(
        this IServiceCollection services,
        Action<SecureMessagingOptions>? configure = null,
        Action<BlazorCrypto.Messaging.Protection.IdentityProtectionOptions>? configureProtection = null) =>
        throw new NotImplementedException();
}
