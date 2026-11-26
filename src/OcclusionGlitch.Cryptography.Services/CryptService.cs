using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Contracts.Snapshots;
using OcclusionGlitch.Cryptography.Services.Factories;
using OcclusionGlitch.Cryptography.Services.Interfaces;
using OcclusionGlitch.Cryptography.Services.Internal.Enums;
using OcclusionGlitch.Cryptography.Services.Internal.Packaging;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using OcclusionGlitch.Cryptography.Services.Internal.Snapshots;
using System.Security.Cryptography;
using System.Text;

namespace OcclusionGlitch.Cryptography.Services;

/// <remarks>
/// The package header is cryptographically bound to the ciphertext in two ways:
/// it is part of the HKDF <c>info</c> (each strategy/key version derives a distinct key) and it prefixes the AEAD associated data
/// (any change to the header fails tag verification).
/// </remarks>
public class CryptService(
    IOptions<GlitchCryptOptions> options,
    IKeyProvider keyProvider
    ) : ICryptService
{
    // === PRIVATE PROPERTIES === /* */
    /// <summary>HKDF info label; the package header is appended to it for every derivation.</summary>
    private static readonly byte[] _kdfInfoLabel = Encoding.ASCII.GetBytes("OcclusionGlitch.Cryptography/crypt/v1");
    private readonly GlitchCryptOptions _options = options.Value;
    /* */

    // === CLIENT METHODS === /* */
    public CryptResultSnapshot EncryptTarget(string plainText, string? associatedData = null)
    {
        // Check if the plain text is valid
        if (string.IsNullOrEmpty(plainText)) throw new GlitchCryptException("Plain text cannot be null or empty.");

        // Get current settings
        var settings = CryptStrategyProvider.GetStrategy(_options.TargetCryptStrategyId);
        byte[] dataBytes = Encoding.UTF8.GetBytes(plainText);

        // Allocate the final package and lay it out: [strategyId (1 byte)] [key version (2 bytes)] [salt] [nonce] [tag] [cipher text]
        byte[] finalPackage = new byte[GetMinPackageLength(settings) + GetCipherTextLength(dataBytes.Length, settings.EngineType)];
        Span<byte> pack = finalPackage;
        PackageHeader.Write(pack, _options.TargetCryptStrategyId, _options.TargetCryptKeyVersion);

        int offset = PackageHeader.Size;
        Span<byte> header = pack.Slice(0, PackageHeader.Size);
        Span<byte> salt = pack.Slice(offset, settings.SaltSize);
        offset += settings.SaltSize;
        Span<byte> nonce = pack.Slice(offset, settings.NonceSize);
        offset += settings.NonceSize;
        Span<byte> tag = pack.Slice(offset, settings.TagSize);
        offset += settings.TagSize;
        Span<byte> cipherText = pack.Slice(offset);

        // Generate random salt and nonce directly into the package
        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);

        byte[]? keyBytes = null;
        Span<byte> derivedKey = stackalloc byte[settings.KeySize];
        try
        {
            // Derive the encryption key (bound to the header) and encrypt directly into the package
            keyBytes = GetCryptKey(_options.TargetCryptKeyVersion);
            DeriveKey(settings, keyBytes, salt, header, derivedKey);

            byte[] aad = BuildAssociatedData(header, associatedData);
            using (ICryptEngine engine = CryptEngineFactory.Create(settings.EngineType, derivedKey, settings.TagSize))
                engine.Encrypt(nonce, dataBytes, cipherText, tag, aad);

            // Formatting result
            var fullCipher = Convert.ToBase64String(finalPackage);
            return new CryptResultSnapshot(fullCipher, PackageHeader.GetBase64Header(fullCipher));
        }
        finally
        {
            // Clear sensitive data from memory
            CryptographicOperations.ZeroMemory(derivedKey);
            CryptographicOperations.ZeroMemory(dataBytes);
            if (keyBytes != null) CryptographicOperations.ZeroMemory(keyBytes);
        }
    }
    public DecryptResultSnapshot Decrypt(string inputCipherText, string? associatedData = null)
    {
        var (package, strategyId, keyVersion, settings) = ParsePackage(inputCipherText);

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
        ReadOnlySpan<byte> cipherText = pack.Slice(offset);

        byte[]? keyBytes = null;
        byte[]? decryptedData = null;
        Span<byte> derivedKey = stackalloc byte[settings.KeySize];
        try
        {
            // Derive the decryption key (bound to the header)
            keyBytes = GetCryptKey(keyVersion);
            DeriveKey(settings, keyBytes, salt, header, derivedKey);

            // Decrypt and verify the authentication tag (throws on tampering of header, payload or associated data)
            decryptedData = new byte[cipherText.Length];
            byte[] aad = BuildAssociatedData(header, associatedData);
            using (ICryptEngine engine = CryptEngineFactory.Create(settings.EngineType, derivedKey, settings.TagSize))
                engine.Decrypt(nonce, cipherText, decryptedData, tag, aad);

            // Decryption successful, convert to string and return
            var plainText = Encoding.UTF8.GetString(decryptedData);
            return new DecryptResultSnapshot(plainText, IsRotationRequired(strategyId, keyVersion), PackageHeader.GetBase64Header(inputCipherText));
        }
        catch (AuthenticationTagMismatchException)
        {
            throw new GlitchCryptException("Decryption failed due to authentication tag mismatch. Data may be corrupted or tampered with.");
        }
        finally
        {
            // Clear sensitive data from memory
            CryptographicOperations.ZeroMemory(derivedKey);
            if (decryptedData != null) CryptographicOperations.ZeroMemory(decryptedData);
            if (keyBytes != null) CryptographicOperations.ZeroMemory(keyBytes);
        }
    }
    public bool RequiresRotation(string cipherText)
    {
        var (_, strategyId, keyVersion, _) = ParsePackage(cipherText);
        return IsRotationRequired(strategyId, keyVersion);
    }
    /* */

    // === PRIVATE METHODS === /* */
    private (byte[] Package, byte StrategyId, ushort KeyVersion, CryptStrategySnapshot Settings) ParsePackage(string cipherText)
    {
        // Decode the package and read its header
        byte[] package = PackageHeader.Decode(cipherText);
        byte strategyId = PackageHeader.ReadStrategyId(package);
        ushort keyVersion = PackageHeader.ReadKeyVersion(package);

        // Validate that the package has enough data to contain all required cryptographic components
        var settings = CryptStrategyProvider.GetStrategy(strategyId);
        if (package.Length < GetMinPackageLength(settings))
            throw new GlitchCryptException("Payload is missing required cryptographic components.");

        return (package, strategyId, keyVersion, settings);
    }
    private bool IsRotationRequired(byte strategyId, ushort keyVersion)
        => strategyId != _options.TargetCryptStrategyId || keyVersion != _options.TargetCryptKeyVersion;
    private byte[] GetCryptKey(ushort keyVersion)
    {
        byte[]? keyBytes;
        try { keyBytes = keyProvider.GetCryptKey(keyVersion); }
        catch (Exception ex) when (ex is not GlitchCryptException)
        {
            throw new GlitchCryptException($"Key provider failed to return the crypt key version {keyVersion}.", ex);
        }

        if (keyBytes is null || keyBytes.Length == 0)
            throw new GlitchCryptException($"Key provider returned an empty crypt key for version {keyVersion}.");
        return keyBytes;
    }
    /// <summary>Derives the AEAD key with HKDF. <c>info</c> = label || header, so every strategy/key version gets a distinct key.</summary>
    private static void DeriveKey(CryptStrategySnapshot settings, ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> header, Span<byte> derivedKey)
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
    private static int GetMinPackageLength(CryptStrategySnapshot settings)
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
