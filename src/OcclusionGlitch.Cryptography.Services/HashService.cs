using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Contracts.Results;
using OcclusionGlitch.Cryptography.Services.Factories;
using OcclusionGlitch.Cryptography.Services.Internal.KeyDerivation;
using OcclusionGlitch.Cryptography.Services.Internal.Packaging;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using OcclusionGlitch.Cryptography.Services.Internal.Snapshots;
using System.Diagnostics.CodeAnalysis;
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
    public string Hash(string plainText)
    {
        ValidatePlainText(plainText);

        // Get the current settings based on the version specified in options
        var settings = HashStrategyProvider.GetStrategy(_options.TargetHashStrategyId);
        byte[] salt = RandomNumberGenerator.GetBytes(settings.SaltSize);

        byte[]? pepperSubKey = null;
        byte[]? keyedInput = null;
        Span<byte> hashBuffer = stackalloc byte[settings.HashSize];
        try
        {
            // Derive the pepper sub-key and the keyed input inside try, so they are wiped even if a later step throws
            pepperSubKey = GetPepperHashKey(_options.TargetPepperKeyVersion);
            keyedInput = PrepareInput(plainText, pepperSubKey);

            // Get the hash engine based on the settings and compute the hash using the data and pepper
            using (var engine = HashEngineFactory.Create(settings.HashEngineType, settings))
                engine.ComputeHash(keyedInput, salt, hashBuffer);

            // Format the result: [strategyId][PepperKeyVersion][salt][hash]
            byte[] finalPackage = new byte[PackageHeader.Size + settings.SaltSize + settings.HashSize];
            PackageHeader.Write(finalPackage, _options.TargetHashStrategyId, _options.TargetPepperKeyVersion);
            salt.CopyTo(finalPackage.AsSpan(PackageHeader.Size, settings.SaltSize));
            hashBuffer.CopyTo(finalPackage.AsSpan(PackageHeader.Size + settings.SaltSize));

            // Convert the final package to Base64 for storage or transmission
            return Convert.ToBase64String(finalPackage);
        }
        finally
        {
            // Clear sensitive data from memory (a null array converts to an empty span, so this is safe if derivation failed)
            CryptographicOperations.ZeroMemory(keyedInput);
            CryptographicOperations.ZeroMemory(pepperSubKey);
        }
    }
    public VerifyResult Verify(string plainText, string storedHash)
    {
        ValidatePlainText(plainText);
        return VerifyParsed(plainText, ParsePackage(storedHash));
    }
    public bool TryVerify(string plainText, string storedHash, [NotNullWhen(true)] out VerifyResult? result)
    {
        result = null;
        if (string.IsNullOrEmpty(plainText) || !TryParsePackage(storedHash, out var parsed))
            return false;

        // Key provider failures still throw: they are infrastructure errors, not a property of the stored hash
        result = VerifyParsed(plainText, parsed);
        return true;
    }
    public bool RequiresRotation(string storedHash)
    {
        var (_, strategyId, keyVersion, _) = ParsePackage(storedHash);
        return IsRotationRequired(strategyId, keyVersion);
    }
    /* */

    // === PRIVATE METHODS === /* */
    private VerifyResult VerifyParsed(string plainText, (byte[] Package, byte StrategyId, ushort KeyVersion, HashStrategySnapshot Settings) parsed)
    {
        var (package, strategyId, keyVersion, settings) = parsed;

        // Unpack the salt and original hash from the package
        ReadOnlySpan<byte> salt = package.AsSpan(PackageHeader.Size, settings.SaltSize);
        ReadOnlySpan<byte> originalHash = package.AsSpan(PackageHeader.Size + settings.SaltSize);

        byte[]? pepperSubKey = null;
        byte[]? keyedInput = null;
        Span<byte> computedHash = stackalloc byte[settings.HashSize];
        try
        {
            // Derive the pepper sub-key (version from the package) and the keyed input inside try, so they are always wiped
            pepperSubKey = GetPepperHashKey(keyVersion);
            keyedInput = PrepareInput(plainText, pepperSubKey);

            // Get the hash engine based on the settings and compute the hash using the data and pepper
            using (var engine = HashEngineFactory.Create(settings.HashEngineType, settings))
                engine.ComputeHash(keyedInput, salt, computedHash);

            // Compare the original hash with the computed hash in a time-constant manner
            var isMatch = CryptographicOperations.FixedTimeEquals(originalHash, computedHash);
            return new VerifyResult(isMatch, IsRotationRequired(strategyId, keyVersion));
        }
        finally
        {
            // Clear sensitive data from memory (a null array converts to an empty span, so this is safe if derivation failed)
            CryptographicOperations.ZeroMemory(keyedInput);
            CryptographicOperations.ZeroMemory(pepperSubKey);
        }
    }
    private bool TryParsePackage(string storedHash, out (byte[] Package, byte StrategyId, ushort KeyVersion, HashStrategySnapshot Settings) parsed)
    {
        try
        {
            parsed = ParsePackage(storedHash);
            return true;
        }
        catch (GlitchCryptException)
        {
            parsed = default;
            return false;
        }
    }
    private (byte[] Package, byte StrategyId, ushort KeyVersion, HashStrategySnapshot Settings) ParsePackage(string storedHash)
    {
        // Decode the package and read its header
        byte[] package = PackageHeader.Decode(storedHash);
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
    // Derive a hash-specific sub-key so the pepper is never reused verbatim across features.
    // The provider's array is only read; the returned sub-key is owned (and wiped) by the caller.
    private byte[] GetPepperHashKey(ushort keyVersion)
        => PepperKeyDerivation.DeriveSubKey(keyProvider.GetRequiredPepperKey(keyVersion), PepperKeyDerivation.HashPurpose);
    private byte[] PrepareInput(string plainText, byte[] pepper)
    {
        // NFKC as recommended by NIST SP 800-63B: visually identical passwords typed on different keyboards/IMEs
        // (full-width characters, ligatures, composed vs decomposed accents) produce the same hash. Case and spaces are preserved.
        string normalizedText = plainText.Normalize(NormalizationForm.FormKC);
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
