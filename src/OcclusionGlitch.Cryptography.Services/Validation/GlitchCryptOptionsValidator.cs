using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services.Factories;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;

namespace OcclusionGlitch.Cryptography.Services.Validation;

/// <summary>
/// Validates <see cref="GlitchCryptOptions"/> against the strategies registered in the system.
/// Registered automatically by <c>AddGlitchCryptography</c> with <c>ValidateOnStart</c>, so a misconfiguration
/// fails at application startup instead of on the first cryptographic call.
/// </summary>
public sealed class GlitchCryptOptionsValidator : IValidateOptions<GlitchCryptOptions>
{
    // === CLIENT METHODS === /* */
    public ValidateOptionsResult Validate(string? name, GlitchCryptOptions options)
    {
        var failures = new List<string>();

        // === STRATEGIES ===
        if (!EncryptionStrategyProvider.IsSupported(options.TargetEncryptionStrategyId))
            failures.Add($"{nameof(options.TargetEncryptionStrategyId)}: encryption strategy '{options.TargetEncryptionStrategyId}' is not supported.");
        else
        {
            // The target strategy is used for every new encryption, so its cipher must be available on this platform
            var engineType = EncryptionStrategyProvider.GetStrategy(options.TargetEncryptionStrategyId).EngineType;
            if (!CipherEngineFactory.IsPlatformSupported(engineType))
                failures.Add($"{nameof(options.TargetEncryptionStrategyId)}: encryption strategy '{options.TargetEncryptionStrategyId}' uses {engineType}, which is not supported on this platform. Choose a different strategy.");
        }
        if (!HashStrategyProvider.IsSupported(options.TargetHashStrategyId))
            failures.Add($"{nameof(options.TargetHashStrategyId)}: hash strategy '{options.TargetHashStrategyId}' is not supported.");
        if (!BlindIndexStrategyProvider.IsSupported(options.TargetBlindIndexStrategyId))
            failures.Add($"{nameof(options.TargetBlindIndexStrategyId)}: blind index strategy '{options.TargetBlindIndexStrategyId}' is not supported.");

        // === KEY VERSIONS ===
        if (options.TargetEncryptionKeyVersion == 0)
            failures.Add($"{nameof(options.TargetEncryptionKeyVersion)}: key version must be in range 1-65535.");
        if (options.TargetPepperKeyVersion == 0)
            failures.Add($"{nameof(options.TargetPepperKeyVersion)}: key version must be in range 1-65535.");

        // === LEGACY BLIND INDEX VERSIONS ===
        if (options.LegacyBlindIndexVersions is null)
            failures.Add($"{nameof(options.LegacyBlindIndexVersions)}: must not be null (use an empty array).");
        else
            for (int i = 0; i < options.LegacyBlindIndexVersions.Length; i++)
            {
                var legacy = options.LegacyBlindIndexVersions[i];
                var path = $"{nameof(options.LegacyBlindIndexVersions)}[{i}]";
                if (legacy is null)
                {
                    failures.Add($"{path}: entry must not be null.");
                    continue;
                }
                if (!BlindIndexStrategyProvider.IsSupported(legacy.StrategyId))
                    failures.Add($"{path}: blind index strategy '{legacy.StrategyId}' is not supported.");
                if (legacy.PepperKeyVersion == 0)
                    failures.Add($"{path}: pepper key version must be in range 1-65535.");
            }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
    /* */
}
