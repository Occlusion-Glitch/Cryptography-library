namespace OcclusionGlitch.Cryptography.Contracts.Results;

/// <summary>
/// The result of a hash verification. Supports deconstruction: <c>var (isMatch, requiresRotation) = hashing.Verify(password, storedHash);</c>
/// </summary>
/// <param name="IsMatch"><c>true</c> if the plain text matches the stored hash.</param>
/// <param name="RequiresRotation">
/// <c>true</c> if the stored hash was produced with an outdated strategy or pepper version.
/// When <see cref="IsMatch"/> is also <c>true</c>, re-hash the plain text with <c>Hash</c> and store the new value.
/// </param>
public readonly record struct VerifyResult(bool IsMatch, bool RequiresRotation);
