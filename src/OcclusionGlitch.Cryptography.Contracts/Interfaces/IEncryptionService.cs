using OcclusionGlitch.Cryptography.Contracts.Results;

namespace OcclusionGlitch.Cryptography.Contracts.Interfaces;

/// <summary>
/// Provides high-level encryption and decryption services using the system's target strategies.
/// Handles the lifecycle of encrypted data, including support for legacy decryption and rotation.
/// </summary>
public interface IEncryptionService
{
    // === CLIENT METHODS === /* */
    /// <summary>
    /// Encrypts the specified plain text using the current target encryption strategy and target key version.
    /// This method is intended for all new encryption operations to ensure data meets current security standards.
    /// </summary>
    /// <param name="plainText">The sensitive data to be encrypted.</param>
    /// <param name="associatedData">Optional additional data to be authenticated but not encrypted. <c>null</c> and an empty string are equivalent; any other value, including whitespace, must be passed identically to <see cref="Decrypt"/>.</param>
    /// <returns>The encrypted package (header + salt + nonce + tag + cipher text) as a Base64 string, ready to be stored.</returns>
    string Encrypt(string plainText, string? associatedData = null);

    /// <summary>
    /// Decrypts the specified cipher text package.
    /// The service automatically resolves the required strategy and key version from the package's header.
    /// Example: <c>var (plainText, requiresRotation) = encryption.Decrypt(cipherText);</c>
    /// </summary>
    /// <param name="cipherText">The full encrypted package (including header and cryptographic payload).</param>
    /// <param name="associatedData">Optional additional data to be authenticated but not encrypted.</param>
    /// <returns>The decrypted plain text and whether the data should be re-encrypted with <see cref="Encrypt"/>.</returns>
    DecryptResult Decrypt(string cipherText, string? associatedData = null);

    /// <summary>
    /// Checks whether a stored cipher package was produced with an outdated strategy or key version, without decrypting it.
    /// Useful for background rotation jobs that need to find stale records cheaply.
    /// </summary>
    /// <param name="cipherText">The full encrypted package (including header) stored in the database.</param>
    /// <returns><c>true</c> if the package does not match the current target strategy and key version.</returns>
    bool RequiresRotation(string cipherText);
    /* */
}
