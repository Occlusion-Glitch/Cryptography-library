namespace OcclusionGlitch.Cryptography.Contracts.Interfaces;

/// <summary>
/// Defines a provider for retrieving cryptographic keys and pepper values based on their versioning.
/// Acts as the bridge between the key storage (Key Management) and the encryption/hashing engines.
/// Which versions are active or legacy is decided by <c>GlitchCryptOptions</c>, not by the provider.
/// </summary>
/// <remarks>
/// Returned arrays remain owned by the provider: the library only reads them and never modifies or wipes them,
/// so implementations may safely return cached arrays. Wiping keys on shutdown is the provider's responsibility.
/// </remarks>
public interface IKeyProvider
{
    // === CLIENT METHODS === /* */
    /// <summary>
    /// Retrieves the encryption key associated with the specified version.
    /// This key is used for symmetric encryption/decryption processes.
    /// </summary>
    /// <param name="keyVersion">The version of the key to retrieve (e.g., TargetEncryptionKeyVersion).</param>
    /// <returns>A byte array containing the raw encryption key.</returns>
    byte[] GetEncryptionKey(ushort keyVersion);

    /// <summary>
    /// Retrieves the pepper key (secret salt) associated with the specified version.
    /// Used to strengthen hashes and generate consistent blind indexes.
    /// </summary>
    /// <param name="keyVersion">The version of the pepper to retrieve (e.g., TargetPepperKeyVersion).</param>
    /// <returns>A byte array containing the raw pepper value.</returns>
    byte[] GetPepperKey(ushort keyVersion);
    /* */
}
