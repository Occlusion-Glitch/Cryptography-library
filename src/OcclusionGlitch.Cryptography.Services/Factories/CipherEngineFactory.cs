using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Services.Interfaces;
using OcclusionGlitch.Cryptography.Services.Internal.Enums;
using OcclusionGlitch.Cryptography.Services.Engines.CipherEngines;
using System.Security.Cryptography;

namespace OcclusionGlitch.Cryptography.Services.Factories;

/// <summary>
/// A factory for creating instances of cryptographic engines based on the specified engine type.
/// </summary>
internal static class CipherEngineFactory
{
    // === FACTORY METHODS === /* */
    /// <summary>
    /// Creates an instance of <see cref="ICipherEngine"/> for the specified algorithm.
    /// </summary>
    /// <param name="engineType">The type of cryptographic engine to create (e.g., AesGcm, ChaCha20Poly1305).</param>
    /// <param name="derivedKey">The symmetric key material used for encryption/decryption.</param>
    /// <param name="tagSize">The size, in bytes, of the authentication tag (used by engines like AES-GCM).</param>
    /// <returns>An implementation of <see cref="ICipherEngine"/>.</returns>
    /// <exception cref="GlitchCryptException">Thrown when the engine type is unknown or not available on the current platform.</exception>
    public static ICipherEngine Create(
        CipherEngineType engineType,
        ReadOnlySpan<byte> derivedKey,
        int tagSize)
    {
        // Check first, so callers get a GlitchCryptException instead of a raw PlatformNotSupportedException
        // (e.g. when decrypting a legacy ChaCha20 package on a platform without ChaCha20 support)
        if (!IsPlatformSupported(engineType))
            throw new GlitchCryptException($"The cipher engine '{engineType}' is not supported on this platform.");

        return engineType switch
        {
            CipherEngineType.AesGcm => new AesGcmEngine(derivedKey, tagSize),
            CipherEngineType.ChaCha20Poly1305 => new ChaCha20Poly1305Engine(derivedKey),
            _ => throw new GlitchCryptException($"The cipher engine type '{engineType}' is not supported by the system.")
        };
    }

    /// <summary>
    /// Determines whether the current platform provides an implementation of the specified engine
    /// (e.g. ChaCha20-Poly1305 is unavailable on some operating systems).
    /// </summary>
    public static bool IsPlatformSupported(CipherEngineType engineType) => engineType switch
    {
        CipherEngineType.AesGcm => AesGcm.IsSupported,
        CipherEngineType.ChaCha20Poly1305 => ChaCha20Poly1305.IsSupported,
        _ => false
    };
    /* */
}