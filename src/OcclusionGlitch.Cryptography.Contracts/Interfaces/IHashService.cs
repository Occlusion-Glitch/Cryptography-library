using OcclusionGlitch.Cryptography.Contracts.Results;
using System.Diagnostics.CodeAnalysis;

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
    /// Like <see cref="Verify"/>, but returns <c>false</c> instead of throwing when verification is impossible because of the input:
    /// the stored hash is malformed (not Base64, unknown strategy, wrong length) or the plain text is null or empty.
    /// Useful for login endpoints, where a corrupted database value should be treated as a failed login rather than a server error.
    /// Example: <c>if (hashing.TryVerify(password, storedHash, out var result) &amp;&amp; result.IsMatch) { ... }</c>
    /// </summary>
    /// <param name="plainText">The raw data to verify.</param>
    /// <param name="storedHash">The hash package (including header) stored in the database.</param>
    /// <param name="result">The verification result when the method returns <c>true</c>; <c>null</c> otherwise (the compiler warns if it is used without checking).</param>
    /// <returns><c>true</c> if verification was performed (check <see cref="VerifyResult.IsMatch"/>); <c>false</c> if the input could not be verified.</returns>
    /// <exception cref="Exceptions.GlitchCryptException">Still thrown for infrastructure failures, e.g. when the key provider cannot supply the pepper.</exception>
    bool TryVerify(string plainText, string storedHash, [NotNullWhen(true)] out VerifyResult? result);

    /// <summary>
    /// Checks whether a stored hash package was produced with an outdated strategy or pepper version, without the plain text.
    /// Useful for reporting how many records are still waiting for rotation.
    /// </summary>
    /// <param name="storedHash">The hash package (including header) stored in the database.</param>
    /// <returns><c>true</c> if the package does not match the current target strategy and pepper version.</returns>
    bool RequiresRotation(string storedHash);
    /* */
}
