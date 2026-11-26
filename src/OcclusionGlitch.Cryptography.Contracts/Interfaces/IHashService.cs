using OcclusionGlitch.Cryptography.Contracts.Results;

namespace OcclusionGlitch.Cryptography.Contracts.Interfaces;

/// <summary>
/// Provides methods for secure data hashing and verification,
/// enforcing the "Target" security standards defined in the system options.
/// </summary>
/// <remarks>
/// Input is normalized with Unicode NFKC before hashing (NIST SP 800-63B), so e.g. full-width or decomposed characters
/// match their standard forms. Case and whitespace are preserved: "Password" and "password " are different passwords.
/// </remarks>
public interface IHashService
{
    // === CLIENT METHODS === /* */
    /// <summary>
    /// Generates a hash package using the current target hashing strategy and the target pepper version.
    /// This is the primary method for protecting new passwords or sensitive data.
    /// </summary>
    /// <param name="plainText">The raw data to be hashed.</param>
    /// <returns>The hash package (header + salt + hash) as a Base64 string, ready to be stored.</returns>
    string Hash(string plainText);

    /// <summary>
    /// Verifies a plain text string against a stored hash package.
    /// The service automatically resolves the strategy and pepper version from the package's header,
    /// allowing for seamless verification of legacy hashes.
    /// Example: <c>var (isMatch, requiresRotation) = hashing.Verify(password, storedHash);</c>
    /// </summary>
    /// <param name="plainText">The raw data to verify.</param>
    /// <param name="storedHash">The hash package (including header) stored in the database.</param>
    /// <returns>Whether the plain text matches and whether the hash should be replaced with a new one from <see cref="Hash"/>.</returns>
    VerifyResult Verify(string plainText, string storedHash);

    /// <summary>
    /// Checks whether a stored hash package was produced with an outdated strategy or pepper version, without the plain text.
    /// Useful for reporting how many records are still waiting for rotation.
    /// </summary>
    /// <param name="storedHash">The hash package (including header) stored in the database.</param>
    /// <returns><c>true</c> if the package does not match the current target strategy and pepper version.</returns>
    bool RequiresRotation(string storedHash);
    /* */
}
