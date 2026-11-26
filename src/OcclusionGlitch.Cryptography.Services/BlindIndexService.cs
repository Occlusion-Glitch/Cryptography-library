using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services.Factories;
using OcclusionGlitch.Cryptography.Services.Interfaces;
using OcclusionGlitch.Cryptography.Services.Internal.KeyDerivation;
using OcclusionGlitch.Cryptography.Services.Internal.Normalization;
using OcclusionGlitch.Cryptography.Services.Internal.Packaging;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using OcclusionGlitch.Cryptography.Services.Internal.Snapshots;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace OcclusionGlitch.Cryptography.Services;

/// <param name="options">The library options.</param>
/// <param name="keyProvider">Provides the pepper keys.</param>
/// <param name="logger">Optional; receives an error when a legacy blind index version is skipped. Resolved automatically by DI when logging is configured.</param>
public class BlindIndexService(
    IOptions<GlitchCryptOptions> options,
    IKeyProvider keyProvider,
    ILogger<BlindIndexService>? logger = null
    ) : IBlindIndexService
{
    // === PRIVATE PROPERTIES === /* */
    private readonly GlitchCryptOptions _options = options.Value;
    private readonly ILogger _logger = (ILogger?)logger ?? NullLogger.Instance;
    /// <summary>Legacy versions already reported as unavailable; each one is logged once per service instance to avoid flooding the log on every search.</summary>
    private readonly ConcurrentDictionary<(byte StrategyId, ushort PepperKeyVersion), byte> _reportedUnavailableVersions = new();
    /* */

    // === CLIENT METHODS === /* */
    public string CreateIndex(string plainText, bool normalize = true)
    {
        ValidatePlainText(plainText);
        string canonicalText = BlindIndexTextNormalizer.Canonicalize(plainText, normalize);

        // Generate a blind index using the target strategy and pepper version specified in options
        return ComputeIndex(canonicalText, _options.TargetBlindIndexStrategyId, _options.TargetPepperKeyVersion);
    }
    public IReadOnlyList<string> CreateSearchIndices(string plainText, bool normalize = true)
    {
        ValidatePlainText(plainText);
        string canonicalText = BlindIndexTextNormalizer.Canonicalize(plainText, normalize);

        // The target index always comes first
        var indices = new List<string> { ComputeIndex(canonicalText, _options.TargetBlindIndexStrategyId, _options.TargetPepperKeyVersion) };

        // Add an index for every legacy (strategy + pepper) pair, skipping duplicates and the target pair itself
        var addedVersions = new HashSet<(byte, ushort)> { (_options.TargetBlindIndexStrategyId, _options.TargetPepperKeyVersion) };
        foreach (var legacy in _options.LegacyBlindIndexVersions ?? [])
        {
            if (legacy is null || !addedVersions.Add((legacy.StrategyId, legacy.PepperKeyVersion)))
                continue;

            try
            {
                indices.Add(ComputeIndex(canonicalText, legacy.StrategyId, legacy.PepperKeyVersion));
            }
            catch (GlitchCryptException ex)
            {
                // A legacy version whose pepper is gone must not break the whole search: skip it and report the misconfiguration
                ReportUnavailableLegacyVersion(legacy.StrategyId, legacy.PepperKeyVersion, ex);
            }
        }

        return indices.AsReadOnly();
    }
    public bool RequiresRotation(string storedIndex)
    {
        var (_, strategyId, keyVersion, _) = ParsePackage(storedIndex);
        return IsRotationRequired(strategyId, keyVersion);
    }
    /* */

    // === PRIVATE METHODS === /* */
    private void ReportUnavailableLegacyVersion(byte strategyId, ushort pepperKeyVersion, GlitchCryptException exception)
    {
        if (!_reportedUnavailableVersions.TryAdd((strategyId, pepperKeyVersion), 0))
            return;

        _logger.LogError(exception,
            "Legacy blind index version (strategy {StrategyId}, pepper key version {PepperKeyVersion}) was skipped because its pepper key is unavailable. " +
            "Records indexed with this version cannot be found. Restore the key or remove the version from {OptionName}.",
            strategyId, pepperKeyVersion, nameof(GlitchCryptOptions.LegacyBlindIndexVersions));
    }
    private string ComputeIndex(string canonicalText, byte strategyId, ushort pepperKeyVersion)
    {
        // Get the blind index strategy settings for the requested strategy ID
        var strategy = BlindIndexStrategyProvider.GetStrategy(strategyId);

        byte[]? pepperSubKey = null;
        byte[]? keyedInput = null;
        try
        {
            // Derive the pepper sub-key and compute the keyed hash inside try, so they are wiped even if a later step throws
            pepperSubKey = GetPepperHashKey(pepperKeyVersion);
            keyedInput = PrepareInput(canonicalText, pepperSubKey, strategy);

            // Format the result: [strategyId][PepperKeyVersion][hash]
            byte[] package = new byte[PackageHeader.Size + strategy.OutputSize];
            PackageHeader.Write(package, strategyId, pepperKeyVersion);
            keyedInput.AsSpan(0, strategy.OutputSize).CopyTo(package.AsSpan(PackageHeader.Size));

            // Convert the package to Base64 for storage or transmission
            return Convert.ToBase64String(package);
        }
        finally
        {
            // Clear sensitive data from memory (a null array converts to an empty span, so this is safe if derivation failed)
            CryptographicOperations.ZeroMemory(keyedInput);
            CryptographicOperations.ZeroMemory(pepperSubKey);
        }
    }
    private (byte[] Package, byte StrategyId, ushort KeyVersion, BlindIndexStrategySnapshot Settings) ParsePackage(string storedIndex)
    {
        // Decode the package and read its header
        byte[] package = PackageHeader.Decode(storedIndex);
        byte strategyId = PackageHeader.ReadStrategyId(package);
        ushort keyVersion = PackageHeader.ReadKeyVersion(package);

        // Validate the payload length against the strategy from the header
        var settings = BlindIndexStrategyProvider.GetStrategy(strategyId);
        if (package.Length != PackageHeader.Size + settings.OutputSize)
            throw new GlitchCryptException("Invalid blind index format. Package length does not match expected size based on metadata.");

        return (package, strategyId, keyVersion, settings);
    }
    private bool IsRotationRequired(byte strategyId, ushort keyVersion)
        => strategyId != _options.TargetBlindIndexStrategyId || keyVersion != _options.TargetPepperKeyVersion;
    private void ValidatePlainText(string plainText)
    {
        // Check if the plain text is null, empty or whitespace
        if (string.IsNullOrWhiteSpace(plainText))
            throw new GlitchCryptException("Plain text cannot be null, empty or whitespace.");
    }
    // Derive a blind-index-specific sub-key so the pepper is never reused verbatim across features.
    // The provider's array is only read; the returned sub-key is owned (and wiped) by the caller.
    private byte[] GetPepperHashKey(ushort keyVersion)
        => PepperKeyDerivation.DeriveSubKey(keyProvider.GetRequiredPepperKey(keyVersion), PepperKeyDerivation.BlindIndexPurpose);
    private byte[] PrepareInput(string canonicalText, byte[] pepper, BlindIndexStrategySnapshot settings)
    {
        // The text is already canonicalized by BlindIndexTextNormalizer
        byte[] dataBytes = Encoding.UTF8.GetBytes(canonicalText);

        // Allocate a buffer for the final hash result
        byte[] finalHash = new byte[settings.OutputSize];
        try
        {
            // Create a blind index engine based on the specified hash algorithm and pepper
            using (IBlindIndexEngine engine = BlindIndexEngineFactory.Create(settings.HashAlgorithm, pepper))
            {
                // Allocate a buffer for the full hash output
                Span<byte> fullHashBuffer = stackalloc byte[engine.HashSize];

                // Compute the hash of the data using the blind index engine
                engine.ComputeHash(dataBytes, fullHashBuffer);
                // Copy only the required number of bytes from the full hash to the final hash buffer
                fullHashBuffer.Slice(0, settings.OutputSize).CopyTo(finalHash);
                CryptographicOperations.ZeroMemory(fullHashBuffer);
            }

            return finalHash;
        }
        finally { CryptographicOperations.ZeroMemory(dataBytes); }
    }
    /* */
}
