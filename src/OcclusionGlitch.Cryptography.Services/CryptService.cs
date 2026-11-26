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

public class CryptService(
    IOptions<GlitchCryptOptions> options,
    IKeyProvider keyProvider
    ) : ICryptService
{
    // === PRIVATE PROPERTIES === /* */
    private readonly GlitchCryptOptions _options = options.Value;
    /* */

    // === CLIENT METHODS === /* */
    public CryptResultSnapshot EncryptTarget(string plainText, string? associatedData = null)
    {
        // Check if the plain text is valid
        if (string.IsNullOrEmpty(plainText)) throw new GlitchCryptException("Plain text cannot be empty.");

        // Check if the key provider is available and can provide a key
        byte[] keyBytes = keyProvider.GetCryptKey(_options.TargetCryptKeyVersion);
        if (keyBytes.Length == 0) throw new GlitchCryptException("Key provider returned an empty key.");

        // Get current settings
        var settings = CryptStrategyProvider.GetStrategy(_options.TargetCryptStrategyId);

        // Encrypt the plain text
        byte[] dataBytes = Encoding.UTF8.GetBytes(plainText);

        // Generate random salt, nonce, and tag
        byte[] salt = RandomNumberGenerator.GetBytes(settings.SaltSize);
        byte[] nonce = RandomNumberGenerator.GetBytes(settings.NonceSize);
        byte[] tag = new byte[settings.TagSize];
        var cipherTextLength = GetCipherTextLength(dataBytes.Length, settings.EngineType);
        byte[] cipherText = new byte[cipherTextLength];

        // Derive the encryption key using HKDF
        Span<byte> derivedKey = stackalloc byte[settings.KeySize];
        try
        {
            HKDF.DeriveKey(settings.KdfHashAlgorithm, keyBytes, derivedKey, salt, ReadOnlySpan<byte>.Empty);

            // Encrypt the data using the strategy's AEAD engine
            using (ICryptEngine engine = CryptEngineFactory.Create(settings.EngineType, derivedKey, settings.TagSize))
            {
                if (!string.IsNullOrWhiteSpace(associatedData))
                {
                    var adBytes = Encoding.UTF8.GetBytes(associatedData);
                    engine.Encrypt(nonce, dataBytes, cipherText, tag, adBytes);
                }
                else
                    engine.Encrypt(nonce, dataBytes, cipherText, tag);
            }

            // Package the final result: [strategyId (1 byte)] [key version (2 bytes)] [salt] [nonce] [tag] [cipher text]
            byte[] finalPackage = new byte[GetMinPackageLength(settings) + cipherTextLength];
            Span<byte> pack = finalPackage;
            PackageHeader.Write(pack, _options.TargetCryptStrategyId, _options.TargetCryptKeyVersion);

            int offset = PackageHeader.Size;
            salt.CopyTo(pack.Slice(offset, settings.SaltSize));
            offset += settings.SaltSize;
            nonce.CopyTo(pack.Slice(offset, settings.NonceSize));
            offset += settings.NonceSize;
            tag.CopyTo(pack.Slice(offset, settings.TagSize));
            offset += settings.TagSize;
            cipherText.CopyTo(pack.Slice(offset, cipherText.Length));

            // Formatting result
            var fullCipher = Convert.ToBase64String(finalPackage);
            return new CryptResultSnapshot(fullCipher, PackageHeader.GetBase64Header(fullCipher));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derivedKey);
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }
    public DecryptResultSnapshot Decrypt(string inputCipherText, string? associatedData = null)
    {
        var (package, strategyId, keyVersion, settings) = ParsePackage(inputCipherText);

        byte[]? keyBytes = null;
        byte[]? decryptedData = null;
        Span<byte> derivedKey = stackalloc byte[settings.KeySize];
        try
        {
            // Unpack the data: [strategyId (1 byte)] [key version (2 bytes)] [salt] [nonce] [tag] [cipher text]
            int offset = PackageHeader.Size;
            ReadOnlySpan<byte> pack = package;
            ReadOnlySpan<byte> salt = pack.Slice(offset, settings.SaltSize);
            offset += settings.SaltSize;
            ReadOnlySpan<byte> nonce = pack.Slice(offset, settings.NonceSize);
            offset += settings.NonceSize;
            ReadOnlySpan<byte> tag = pack.Slice(offset, settings.TagSize);
            offset += settings.TagSize;
            ReadOnlySpan<byte> cipherText = pack.Slice(offset);

            // Derive the decryption key using HKDF
            keyBytes = keyProvider.GetCryptKey(keyVersion);
            HKDF.DeriveKey(settings.KdfHashAlgorithm, keyBytes, derivedKey, salt, ReadOnlySpan<byte>.Empty);

            // Decrypt and verify the authentication tag (throws on tampering)
            decryptedData = new byte[cipherText.Length];
            using (ICryptEngine engine = CryptEngineFactory.Create(settings.EngineType, derivedKey, settings.TagSize))
            {
                if (!string.IsNullOrWhiteSpace(associatedData))
                {
                    byte[] adBytes = Encoding.UTF8.GetBytes(associatedData);
                    engine.Decrypt(nonce, cipherText, decryptedData, tag, adBytes);
                }
                else engine.Decrypt(nonce, cipherText, decryptedData, tag);
            }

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
