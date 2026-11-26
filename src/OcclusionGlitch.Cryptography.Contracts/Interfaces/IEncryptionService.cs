using OcclusionGlitch.Cryptography.Contracts.Results;
using System.Diagnostics.CodeAnalysis;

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
    /// Like <see cref="Decrypt"/>, but returns <c>false</c> instead of throwing when the package cannot be decrypted because of the input:
    /// it is malformed (not Base64, unknown strategy, too short), tampered with, or the associated data does not match.
    /// Example: <c>if (encryption.TryDecrypt(cipherText, out var result, userId)) { ... }</c>
    /// </summary>
    /// <param name="cipherText">The full encrypted package (including header and cryptographic payload).</param>
    /// <param name="result">The decrypted plain text and rotation flag when the method returns <c>true</c>; <c>null</c> otherwise (the compiler warns if it is used without checking).</param>
    /// <param name="associatedData">Optional additional data to be authenticated; must match the value used in <see cref="Encrypt"/>.</param>
    /// <returns><c>true</c> if the package was decrypted and authenticated; otherwise <c>false</c>.</returns>
    /// <exception cref="Exceptions.GlitchCryptException">Still thrown for infrastructure failures, e.g. when the key provider cannot supply the key or the cipher is not supported on this platform.</exception>
    bool TryDecrypt(string cipherText, [NotNullWhen(true)] out DecryptResult? result, string? associatedData = null);

    /// <summary>
    /// Checks whether a stored cipher package was produced with an outdated strategy or key version, without decrypting it.
    /// Useful for background rotation jobs that need to find stale records cheaply.
    /// </summary>
    /// <param name="cipherText">The full encrypted package (including header) stored in the database.</param>
    /// <returns><c>true</c> if the package does not match the current target strategy and key version.</returns>
    bool RequiresRotation(string cipherText);
    /* */
}
