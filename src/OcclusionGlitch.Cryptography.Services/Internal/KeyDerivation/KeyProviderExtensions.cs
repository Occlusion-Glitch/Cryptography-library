using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;

namespace OcclusionGlitch.Cryptography.Services.Internal.KeyDerivation;

/// <summary>
/// Validated access to <see cref="IKeyProvider"/> shared by all services.
/// </summary>
/// <remarks>
/// Arrays returned by the provider are owned by the provider (it may cache them), so they are exposed as read-only spans
/// and must never be modified or wiped. Services only wipe buffers they allocate themselves (derived keys, sub-keys, plain text).
/// </remarks>
internal static class KeyProviderExtensions
{
    // === CLIENT METHODS === /* */
    /// <summary>Returns the encryption key for the version, or throws <see cref="GlitchCryptException"/> if it is missing or empty.</summary>
    public static ReadOnlySpan<byte> GetRequiredEncryptionKey(this IKeyProvider keyProvider, ushort keyVersion)
        => GetRequired(() => keyProvider.GetEncryptionKey(keyVersion), "encryption", keyVersion);

    /// <summary>Returns the pepper key for the version, or throws <see cref="GlitchCryptException"/> if it is missing or empty.</summary>
    public static ReadOnlySpan<byte> GetRequiredPepperKey(this IKeyProvider keyProvider, ushort keyVersion)
        => GetRequired(() => keyProvider.GetPepperKey(keyVersion), "pepper", keyVersion);
    /* */

    // === PRIVATE METHODS === /* */
    private static ReadOnlySpan<byte> GetRequired(Func<byte[]?> getKey, string keyKind, ushort keyVersion)
    {
        byte[]? key;
        try { key = getKey(); }
        catch (Exception ex) when (ex is not GlitchCryptException)
        {
            throw new GlitchCryptException($"Key provider failed to return the {keyKind} key version {keyVersion}.", ex);
        }

        if (key is null || key.Length == 0)
            throw new GlitchCryptException($"Key provider returned an empty {keyKind} key for version {keyVersion}.");
        return key;
    }
    /* */
}
