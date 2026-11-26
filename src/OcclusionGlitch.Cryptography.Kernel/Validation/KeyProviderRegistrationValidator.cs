using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;

namespace OcclusionGlitch.Cryptography.Kernel.Validation;

/// <summary>
/// Fails startup validation with a clear message when no <see cref="IKeyProvider"/> is registered,
/// instead of a generic DI resolution error on the first cryptographic call.
/// Only checks the registration; the provider itself is not created.
/// </summary>
internal sealed class KeyProviderRegistrationValidator(IServiceProviderIsService serviceProviderIsService) : IValidateOptions<GlitchCryptOptions>
{
    // === CLIENT METHODS === /* */
    public ValidateOptionsResult Validate(string? name, GlitchCryptOptions options)
        => serviceProviderIsService.IsService(typeof(IKeyProvider))
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(
                $"No {nameof(IKeyProvider)} is registered. Call AddKeyProvider<TProvider>() on the builder returned by AddGlitchCryptography().");
    /* */
}
