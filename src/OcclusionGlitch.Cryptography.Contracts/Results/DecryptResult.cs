namespace OcclusionGlitch.Cryptography.Contracts.Results;

/// <summary>
/// The result of a decryption. Supports deconstruction: <c>var (plainText, requiresRotation) = encryption.Decrypt(cipherText);</c>
/// </summary>
/// <param name="PlainText">The decrypted plain text.</param>
/// <param name="RequiresRotation">
/// <c>true</c> if the data was encrypted with an outdated strategy or key version and should be re-encrypted with <c>Encrypt</c>.
/// </param>
public readonly record struct DecryptResult(string PlainText, bool RequiresRotation)
{
    // === CLIENT METHODS === /* */
    /// <summary>Returns a description that never contains the plain text, so logging the whole result does not leak secrets.</summary>
    public override string ToString() => $"{nameof(DecryptResult)} {{ {nameof(PlainText)} = ***, {nameof(RequiresRotation)} = {RequiresRotation} }}";
    /* */
}
