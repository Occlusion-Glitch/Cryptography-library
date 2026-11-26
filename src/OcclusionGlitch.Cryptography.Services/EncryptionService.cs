using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Contracts.Results;
using OcclusionGlitch.Cryptography.Services.Factories;
using OcclusionGlitch.Cryptography.Services.Interfaces;
using OcclusionGlitch.Cryptography.Services.Internal.Enums;
using OcclusionGlitch.Cryptography.Services.Internal.KeyDerivation;
using OcclusionGlitch.Cryptography.Services.Internal.Packaging;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using OcclusionGlitch.Cryptography.Services.Internal.Snapshots;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

namespace OcclusionGlitch.Cryptography.Services;

/// <remarks>
/// The package header is cryptographically bound to the ciphertext in two ways:
/// it is part of the HKDF <c>info</c> (each strategy/key version derives a distinct key) and it prefixes the AEAD associated data
/// (any change to the header fails tag verification).
/// </remarks>
public class EncryptionService(
    IOptions<GlitchCryptOptions> options,
    IKeyProvider keyProvider
    ) : IEncryptionService
{
    // === PRIVATE PROPERTIES === /* */
    /// <summary>
    /// HKDF info label; the package header is appended to it for every derivation.
    /// Part of the stored format: do NOT rename it together with the service ("crypt" is intentional),
    /// or every existing ciphertext becomes undecryptable (pinned by GoldenVectorTests).
    /// </summary>
    private static readonly byte[] _kdfInfoLabel = Encoding.ASCII.GetBytes("OcclusionGlitch.Cryptography/crypt/v1");
    private readonly GlitchCryptOptions _options = options.Value;
    /* */

    // === CLIENT METHODS === /* */
    public string Encrypt(string plainText, string? associatedData = null)
    {
        // Check if the plain text is valid
        if (string.IsNullOrEmpty(plainText)) throw new GlitchCryptException("Plain text cannot be null or empty.");

        // Get current settings
        var settings = EncryptionStrategyProvider.GetStrategy(_options.TargetEncryptionStrategyId);
        byte[] dataBytes = Encoding.UTF8.GetBytes(plainText);

        // Allocate the final package and lay it out: [strategyId (1 byte)] [key version (2 bytes)] [salt] [nonce] [tag] [cipher text]
        byte[] finalPackage = new byte[GetMinPackageLength(settings) + GetCipherTextLength(dataBytes.Length, settings.EngineType)];
        Span<byte> pack = finalPackage;
        PackageHeader.Write(pack, _options.TargetEncryptionStrategyId, _options.TargetEncryptionKeyVersion);

        int offset = PackageHeader.Size;
        Span<byte> header = pack.Slice(0, PackageHeader.Size);
        Span<byte> salt = pack.Slice(offset, settings.SaltSize);
        offset += settings.SaltSize;
        Span<byte> nonce = pack.Slice(offset, settings.NonceSize);
        offset += settings.NonceSize;
        Span<byte> tag = pack.Slice(offset, settings.TagSize);
        offset += settings.TagSize;
        Span<byte> cipherBytes = pack.Slice(offset);

        // Generate random salt and nonce directly into the package
        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);

        Span<byte> derivedKey = stackalloc byte[settings.KeySize];
        try
        {
            // Derive the encryption key (bound to the header) and encrypt directly into the package
            DeriveKey(settings, keyProvider.GetRequiredEncryptionKey(_options.TargetEncryptionKeyVersion), salt, header, derivedKey);

            byte[] aad = BuildAssociatedData(header, associatedData);
            using (ICipherEngine engine = CipherEngineFactory.Create(settings.EngineType, derivedKey, settings.TagSize))
                engine.Encrypt(nonce, dataBytes, cipherBytes, tag, aad);

            // Formatting result
            return Convert.ToBase64String(finalPackage);
        }
        finally
        {
            // Clear our own sensitive buffers (the provider's key array is never touched)
            CryptographicOperations.ZeroMemory(derivedKey);
            CryptographicOperations.ZeroMemory(dataBytes);
        }
    }
    public DecryptResult Decrypt(string cipherText, string? associatedData = null)
    {
        if (!TryDecryptParsed(ParsePackage(cipherText), associatedData, out var result))
            throw new GlitchCryptException("Decryption failed due to authentication tag mismatch. Data may be corrupted or tampered with.");
        return result;
    }
    public bool TryDecrypt(string cipherText, [NotNullWhen(true)] out DecryptResult? result, string? associatedData = null)
    {
        result = null;
        // Key provider and platform failures still throw: they are infrastructure errors, not a property of the stored package
        return TryParsePackage(cipherText, out var parsed) && TryDecryptParsed(parsed, associatedData, out result);
    }
    public bool RequiresRotation(string cipherText)
    {
        var (_, strategyId, keyVersion, _) = ParsePackage(cipherText);
        return IsRotationRequired(strategyId, keyVersion);
    }
    /* */

    // === PRIVATE METHODS === /* */
    /// <summary>Decrypts an already parsed package; returns <c>false</c> when the authentication tag does not match (tampered data or wrong associated data).</summary>
    private bool TryDecryptParsed((byte[] Package, byte StrategyId, ushort KeyVersion, EncryptionStrategySnapshot Settings) parsed, string? associatedData, [NotNullWhen(true)] out DecryptResult? result)
    {
        var (package, strategyId, keyVersion, settings) = parsed;

        // Unpack the data: [strategyId (1 byte)] [key version (2 bytes)] [salt] [nonce] [tag] [cipher text]
        int offset = PackageHeader.Size;
        ReadOnlySpan<byte> pack = package;
        ReadOnlySpan<byte> header = pack.Slice(0, PackageHeader.Size);
        ReadOnlySpan<byte> salt = pack.Slice(offset, settings.SaltSize);
        offset += settings.SaltSize;
        ReadOnlySpan<byte> nonce = pack.Slice(offset, settings.NonceSize);
        offset += settings.NonceSize;
        ReadOnlySpan<byte> tag = pack.Slice(offset, settings.TagSize);
        offset += settings.TagSize;
        ReadOnlySpan<byte> cipherBytes = pack.Slice(offset);

        byte[]? decryptedData = null;
        Span<byte> derivedKey = stackalloc byte[settings.KeySize];
        try
        {
            // Derive the decryption key (bound to the header)
            DeriveKey(settings, keyProvider.GetRequiredEncryptionKey(keyVersion), salt, header, derivedKey);

            // Decrypt and verify the authentication tag (throws on tampering of header, payload or associated data)
            decryptedData = new byte[cipherBytes.Length];
            byte[] aad = BuildAssociatedData(header, associatedData);
            using (ICipherEngine engine = CipherEngineFactory.Create(settings.EngineType, derivedKey, settings.TagSize))
                engine.Decrypt(nonce, cipherBytes, decryptedData, tag, aad);

            // Decryption successful, convert to string and return
            var plainText = Encoding.UTF8.GetString(decryptedData);
            result = new DecryptResult(plainText, IsRotationRequired(strategyId, keyVersion));
            return true;
        }
        catch (AuthenticationTagMismatchException)
        {
            result = null;
            return false;
        }
        finally
        {
            // Clear our own sensitive buffers (the provider's key array is never touched)
            CryptographicOperations.ZeroMemory(derivedKey);
            if (decryptedData != null) CryptographicOperations.ZeroMemory(decryptedData);
        }
    }
    private bool TryParsePackage(string cipherText, out (byte[] Package, byte StrategyId, ushort KeyVersion, EncryptionStrategySnapshot Settings) parsed)
    {
        try
        {
            parsed = ParsePackage(cipherText);
            return true;
        }
        catch (GlitchCryptException)
        {
            parsed = default;
            return false;
        }
    }
    private (byte[] Package, byte StrategyId, ushort KeyVersion, EncryptionStrategySnapshot Settings) ParsePackage(string cipherText)
    {
        // Decode the package and read its header
        byte[] package = PackageHeader.Decode(cipherText);
        byte strategyId = PackageHeader.ReadStrategyId(package);
        ushort keyVersion = PackageHeader.ReadKeyVersion(package);

        // Validate that the package has enough data to contain all required cryptographic components
        var settings = EncryptionStrategyProvider.GetStrategy(strategyId);
        if (package.Length < GetMinPackageLength(settings))
            throw new GlitchCryptException("Payload is missing required cryptographic components.");

        return (package, strategyId, keyVersion, settings);
    }
    private bool IsRotationRequired(byte strategyId, ushort keyVersion)
        => strategyId != _options.TargetEncryptionStrategyId || keyVersion != _options.TargetEncryptionKeyVersion;
    /// <summary>Derives the AEAD key with HKDF. <c>info</c> = label || header, so every strategy/key version gets a distinct key.</summary>
    private static void DeriveKey(EncryptionStrategySnapshot settings, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> header, Span<byte> derivedKey)
    {
        Span<byte> info = stackalloc byte[_kdfInfoLabel.Length + PackageHeader.Size];
        _kdfInfoLabel.CopyTo(info);
        header.CopyTo(info.Slice(_kdfInfoLabel.Length));
        HKDF.DeriveKey(settings.KdfHashAlgorithm, masterKey, derivedKey, salt, info);
    }
    /// <summary>
    /// Builds the AEAD associated data: header || UTF-8(associatedData). The header has a fixed length, so the encoding is unambiguous.
    /// <c>null</c> and an empty string are equivalent; any other value (including whitespace) is authenticated as-is.
    /// </summary>
    private static byte[] BuildAssociatedData(ReadOnlySpan<byte> header, string? associatedData)
    {
        int userLength = associatedData is null ? 0 : Encoding.UTF8.GetByteCount(associatedData);
        byte[] aad = new byte[PackageHeader.Size + userLength];
        header.CopyTo(aad);
        if (userLength > 0) Encoding.UTF8.GetBytes(associatedData, aad.AsSpan(PackageHeader.Size));
        return aad;
    }
    // Format of the package: [strategyId (1 byte)] [key version (2 bytes)] [salt] [nonce] [tag] [cipher text]
    private static int GetMinPackageLength(EncryptionStrategySnapshot settings)
        => PackageHeader.Size + settings.SaltSize + settings.NonceSize + settings.TagSize;
    private static int GetCipherTextLength(int plaintextLength, CipherEngineType engineType)
        => engineType switch
        {
            CipherEngineType.AesGcm => plaintextLength, // AES-GCM does not expand the ciphertext (tag is separate)
            CipherEngineType.ChaCha20Poly1305 => plaintextLength, // ChaCha20-Poly1305 also does not expand the ciphertext (tag is separate)
            _ => throw new GlitchCryptException("Unsupported cipher engine type.")
        };
    /* */
}
