using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Kernel.Interfaces;
using OcclusionGlitch.Cryptography.Kernel.Validation;
using OcclusionGlitch.Cryptography.Services;
using OcclusionGlitch.Cryptography.Services.Validation;

namespace OcclusionGlitch.Cryptography.Kernel;

public static class GlitchCryptExtensions
{
    // === CLIENT METHODS === /* */
    /// <summary>
    /// Registers GlitchCrypt services with options bound from a configuration section, e.g.
    /// <c>services.AddGlitchCryptography(configuration.GetSection("GlitchCrypt")).AddKeyProvider&lt;MyKeyProvider&gt;()</c>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configuration">The configuration section bound to <see cref="GlitchCryptOptions"/>.</param>
    public static IGlitchCryptBuilder AddGlitchCryptography(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return services.AddGlitchCryptographyCore(builder => builder.Bind(configuration));
    }

    /// <summary>
    /// Registers GlitchCrypt services with options configured in code.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">A delegate that configures <see cref="GlitchCryptOptions"/>.</param>
    public static IGlitchCryptBuilder AddGlitchCryptography(this IServiceCollection services, Action<GlitchCryptOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        return services.AddGlitchCryptographyCore(builder => builder.Configure(configure));
    }

    /// <summary>
    /// Registers GlitchCrypt services with default options (they can still be configured later via <c>services.Configure</c>).
    /// </summary>
    /// <param name="services">The service collection.</param>
    public static IGlitchCryptBuilder AddGlitchCryptography(this IServiceCollection services)
        => services.AddGlitchCryptographyCore(_ => { });
    /* */

    // === PRIVATE METHODS === /* */
    private static IGlitchCryptBuilder AddGlitchCryptographyCore(this IServiceCollection services, Action<OptionsBuilder<GlitchCryptOptions>> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(services);

        // === OPTIONS SECTION ===
        // ValidateOnStart runs the validator when the host starts; without a host it runs on first options access
        var optionsBuilder = services.AddOptions<GlitchCryptOptions>();
        configureOptions(optionsBuilder);
        optionsBuilder.ValidateOnStart();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<GlitchCryptOptions>, GlitchCryptOptionsValidator>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<GlitchCryptOptions>, KeyProviderRegistrationValidator>());

        // === SERVICES SECTION ===
        services.TryAddSingleton<IEncryptionService, EncryptionService>();
        services.TryAddSingleton<IHashService, HashService>();
        services.TryAddSingleton<IBlindIndexService, BlindIndexService>();
        return new GlitchCryptBuilder(services);
    }
    /* */
}
