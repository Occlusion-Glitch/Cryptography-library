using Microsoft.Extensions.DependencyInjection;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;

namespace OcclusionGlitch.Cryptography.Kernel.Interfaces;

/// <summary>
/// Fluent builder returned by <c>AddGlitchCryptography</c> for configuring additional GlitchCrypt dependencies.
/// </summary>
public interface IGlitchCryptBuilder
{
    // === PROPERTIES === /* */
    /// <summary>Gets the service collection the GlitchCrypt services are registered in.</summary>
    IServiceCollection Services { get; }
    /* */

    // === CLIENT METHODS === /* */
    /// <summary>Registers <typeparamref name="TProvider"/> as the singleton <see cref="IKeyProvider"/>.</summary>
    IGlitchCryptBuilder AddKeyProvider<TProvider>() where TProvider : class, IKeyProvider;

    /// <summary>Registers an existing instance as the singleton <see cref="IKeyProvider"/>.</summary>
    IGlitchCryptBuilder AddKeyProvider(IKeyProvider keyProvider);

    /// <summary>Registers a factory that creates the singleton <see cref="IKeyProvider"/>.</summary>
    IGlitchCryptBuilder AddKeyProvider(Func<IServiceProvider, IKeyProvider> factory);
    /* */
}
