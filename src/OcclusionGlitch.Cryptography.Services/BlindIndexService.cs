using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Contracts.Snapshots;
using OcclusionGlitch.Cryptography.Services.Factories;
using OcclusionGlitch.Cryptography.Services.Interfaces;
using OcclusionGlitch.Cryptography.Services.Internal.KeyDerivation;
using OcclusionGlitch.Cryptography.Services.Internal.Normalization;
using OcclusionGlitch.Cryptography.Services.Internal.Packaging;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using OcclusionGlitch.Cryptography.Services.Internal.Snapshots;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;

namespace OcclusionGlitch.Cryptography.Services;

public class BlindIndexService(
    IOptions<GlitchCryptOptions> options,
    IKeyProvider keyProvider
    ) : IBlindIndexService
{
    // === PRIVATE PROPERTIES === /* */
    private readonly GlitchCryptOptions _options = options.Value;
    /* */

    // === CLIENT METHODS === /* */
    public BlindIndexResultSnapshot GenerateSearchIndices(string plainText, bool normalize = true)
    {
        ValidatePlainText(plainText);
        string canonicalText = BlindIndexTextNormalizer.Canonicalize(plainText, normalize);

        // The target index always comes first
        var builder = ImmutableArray.CreateBuilder<BlindIndexSnapshot>();
        builder.Add(CreateBlindIndexSnapshot(canonicalText, _options.TargetBlindIndexStrategyId, _options.TargetPepperKeyVersion, requiresRotation: false));

        // Add an index for every legacy (strategy + pepper) pair, skipping duplicates and the target pair itself
        var addedVersions = new HashSet<(byte, ushort)> { (_options.TargetBlindIndexStrategyId, _options.TargetPepperKeyVersion) };
        foreach (var legacy in _options.LegacyBlindIndexVersions ?? [])
            if (legacy is not null && addedVersions.Add((legacy.StrategyId, legacy.PepperKeyVersion)))
                builder.Add(CreateBlindIndexSnapshot(canonicalText, legacy.StrategyId, legacy.PepperKeyVersion, requiresRotation: true));

        // RequiresRotation is true when legacy versions are still searched, i.e. some stored indices may be stale
        return new BlindIndexResultSnapshot(builder.ToImmutable(), builder.Count > 1);
    }
    public BlindIndexSnapshot GenerateTargetBlindIndex(string plainText, bool normalize = true)
    {
        ValidatePlainText(plainText);
        string canonicalText = BlindIndexTextNormalizer.Canonicalize(plainText, normalize);

        // Generate a blind index using the target strategy and pepper version specified in options
        return CreateBlindIndexSnapshot(canonicalText, _options.TargetBlindIndexStrategyId, _options.TargetPepperKeyVersion, requiresRotation: false);
    }
    public bool RequiresRotation(string fullBlindIndex)
    {
        var (_, strategyId, keyVersion, _) = ParsePackage(fullBlindIndex);
        return IsRotationRequired(strategyId, keyVersion);
    }
    /* */

    // === PRIVATE METHODS === /* */
    private BlindIndexSnapshot CreateBlindIndexSnapshot(string canonicalText, byte strategyId, ushort pepperKeyVersion, bool requiresRotation)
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
            var fullBlindIndex = Convert.ToBase64String(package);
            return new BlindIndexSnapshot(fullBlindIndex, requiresRotation, PackageHeader.GetBase64Header(package));
        }
        finally
        {
            // Clear sensitive data from memory (a null array converts to an empty span, so this is safe if derivation failed)
            CryptographicOperations.ZeroMemory(keyedInput);
            CryptographicOperations.ZeroMemory(pepperSubKey);
        }
    }
    private (byte[] Package, byte StrategyId, ushort KeyVersion, BlindIndexStrategySnapshot Settings) ParsePackage(string fullBlindIndex)
    {
        // Decode the package and read its header
        byte[] package = PackageHeader.Decode(fullBlindIndex);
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
