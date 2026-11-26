using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Contracts.Snapshots;
using OcclusionGlitch.Cryptography.Services.Factories;
using OcclusionGlitch.Cryptography.Services.Internal.KeyDerivation;
using OcclusionGlitch.Cryptography.Services.Internal.Packaging;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using OcclusionGlitch.Cryptography.Services.Internal.Snapshots;
using System.Security.Cryptography;
using System.Text;

namespace OcclusionGlitch.Cryptography.Services;

public class HashService(
    IOptions<GlitchCryptOptions> options,
    IKeyProvider keyProvider
    ) : IHashService
{
    // === PRIVATE PROPERTIES === /* */
    private readonly GlitchCryptOptions _options = options.Value;
    /* */

    // === CLIENT METHODS === /* */
    public HashResultSnapshot GenerateTargetHash(string plainText)
    {
        ValidatePlainText(plainText);

        // Get the current settings based on the version specified in options
        var settings = HashStrategyProvider.GetStrategy(_options.TargetHashStrategyId);
        byte[] pepperBytes = GetPepperHashKey(_options.TargetPepperKeyVersion);
        byte[] salt = RandomNumberGenerator.GetBytes(settings.SaltSize);
        byte[] keyedInput = PrepareInput(plainText, pepperBytes);

        Span<byte> hashBuffer = stackalloc byte[settings.HashSize];
        try
        {
            // Get the hash engine based on the settings and compute the hash using the data and pepper
            using (var engine = HashEngineFactory.Create(settings.HashEngineType, settings))
                engine.ComputeHash(keyedInput, salt, hashBuffer);

            // Format the result: [strategyId][PepperKeyVersion][salt][hash]
            byte[] finalPackage = new byte[PackageHeader.Size + settings.SaltSize + settings.HashSize];
            PackageHeader.Write(finalPackage, _options.TargetHashStrategyId, _options.TargetPepperKeyVersion);
            salt.CopyTo(finalPackage.AsSpan(PackageHeader.Size, settings.SaltSize));
            hashBuffer.CopyTo(finalPackage.AsSpan(PackageHeader.Size + settings.SaltSize));

            // Convert the final package to Base64 for storage or transmission
            var fullHash = Convert.ToBase64String(finalPackage);
            return new HashResultSnapshot(fullHash, PackageHeader.GetBase64Header(fullHash));
        }
        finally
        {
            // Clear sensitive data from memory
            CryptographicOperations.ZeroMemory(keyedInput);
            CryptographicOperations.ZeroMemory(pepperBytes);
        }
    }
    public VerifyHashResultSnapshot VerifyHash(string plainText, string hashedPackage)
    {
        ValidatePlainText(plainText);
        var (package, strategyId, keyVersion, settings) = ParsePackage(hashedPackage);

        // Pepper key retrieval based on the key version from the package
        byte[] pepperBytes = GetPepperHashKey(keyVersion);

        // Unpack the salt and original hash from the package
        ReadOnlySpan<byte> salt = package.AsSpan(PackageHeader.Size, settings.SaltSize);
        ReadOnlySpan<byte> originalHash = package.AsSpan(PackageHeader.Size + settings.SaltSize);
        byte[] keyedInput = PrepareInput(plainText, pepperBytes);

        // Compute the hash using the same settings, salt, and pepper
        Span<byte> computedHash = stackalloc byte[settings.HashSize];
        try
        {
            // Get the hash engine based on the settings and compute the hash using the data and pepper
            using (var engine = HashEngineFactory.Create(settings.HashEngineType, settings))
                engine.ComputeHash(keyedInput, salt, computedHash);

            // Compare the original hash with the computed hash in a time-constant manner
            var isMatch = CryptographicOperations.FixedTimeEquals(originalHash, computedHash);
            return new VerifyHashResultSnapshot(isMatch, IsRotationRequired(strategyId, keyVersion), PackageHeader.GetBase64Header(hashedPackage));
        }
        finally
        {
            // Clear sensitive data from memory
            CryptographicOperations.ZeroMemory(keyedInput);
            CryptographicOperations.ZeroMemory(pepperBytes);
        }
    }
    public bool RequiresRotation(string hashedPackage)
    {
        var (_, strategyId, keyVersion, _) = ParsePackage(hashedPackage);
        return IsRotationRequired(strategyId, keyVersion);
    }
    /* */

    // === PRIVATE METHODS === /* */
    private (byte[] Package, byte StrategyId, ushort KeyVersion, HashStrategySnapshot Settings) ParsePackage(string hashedPackage)
    {
        // Decode the package and read its header
        byte[] package = PackageHeader.Decode(hashedPackage);
        byte strategyId = PackageHeader.ReadStrategyId(package);
        ushort keyVersion = PackageHeader.ReadKeyVersion(package);

        // Validate the payload length against the strategy from the header
        var settings = HashStrategyProvider.GetStrategy(strategyId);
        if (package.Length != PackageHeader.Size + settings.SaltSize + settings.HashSize)
            throw new GlitchCryptException("Invalid hashed package format. Package length does not match expected size based on metadata.");

        return (package, strategyId, keyVersion, settings);
    }
    private bool IsRotationRequired(byte strategyId, ushort keyVersion)
        => strategyId != _options.TargetHashStrategyId || keyVersion != _options.TargetPepperKeyVersion;
    private void ValidatePlainText(string plainText)
    {
        // Check if the plain text is null or empty (whitespace is a valid password)
        if (string.IsNullOrEmpty(plainText))
            throw new GlitchCryptException("Plain text cannot be null or empty.");
    }
    private byte[] GetPepperHashKey(ushort keyVersion)
    {
        byte[]? pepperBytes;
        try { pepperBytes = keyProvider.GetPepperKey(keyVersion); }
        catch (Exception ex) when (ex is not GlitchCryptException)
        {
            throw new GlitchCryptException($"Key provider failed to return the pepper key version {keyVersion}.", ex);
        }

        if (pepperBytes is null || pepperBytes.Length == 0)
            throw new GlitchCryptException($"Key provider returned an empty pepper key for version {keyVersion}.");
        try
        {
            // Derive a hash-specific sub-key so the pepper is never reused verbatim across features
            return PepperKeyDerivation.DeriveSubKey(pepperBytes, PepperKeyDerivation.HashPurpose);
        }
        finally { CryptographicOperations.ZeroMemory(pepperBytes); }
    }
    private byte[] PrepareInput(string plainText, byte[] pepper)
    {
        string normalizedText = plainText.Normalize(NormalizationForm.FormC);
        byte[] dataBytes = Encoding.UTF8.GetBytes(normalizedText);
        try
        {
            using var hmac = new HMACSHA256(pepper);
            return hmac.ComputeHash(dataBytes);
        }
        finally { CryptographicOperations.ZeroMemory(dataBytes); }
    }
    /* */
}
