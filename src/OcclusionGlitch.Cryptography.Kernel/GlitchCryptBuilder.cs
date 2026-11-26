using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Kernel.Interfaces;

namespace OcclusionGlitch.Cryptography.Kernel;

/// <inheritdoc cref="IGlitchCryptBuilder"/>
public class GlitchCryptBuilder(IServiceCollection services) : IGlitchCryptBuilder
{
    // === PROPERTIES === /* */
    public IServiceCollection Services { get; } = services;
    /* */

    // === CLIENT METHODS === /* */
    // Replace (not Add) so calling AddKeyProvider again swaps the provider instead of registering two
    public IGlitchCryptBuilder AddKeyProvider<TProvider>() where TProvider : class, IKeyProvider
    {
        Services.Replace(ServiceDescriptor.Singleton<IKeyProvider, TProvider>());
        return this;
    }
    public IGlitchCryptBuilder AddKeyProvider(IKeyProvider keyProvider)
    {
        ArgumentNullException.ThrowIfNull(keyProvider);
        Services.Replace(ServiceDescriptor.Singleton(keyProvider));
        return this;
    }
    public IGlitchCryptBuilder AddKeyProvider(Func<IServiceProvider, IKeyProvider> factory)
    {
        ArgumentNullException.ThrowIfNull(factory);
        Services.Replace(ServiceDescriptor.Singleton(factory));
        return this;
    }
    /* */
}
