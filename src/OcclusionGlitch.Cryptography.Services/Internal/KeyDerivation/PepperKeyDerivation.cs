using System.Security.Cryptography;
using System.Text;

namespace OcclusionGlitch.Cryptography.Services.Internal.KeyDerivation;

/// <summary>
/// Derives purpose-specific sub-keys from a raw pepper key using HKDF (RFC 5869).
/// Guarantees domain separation: the same pepper never produces identical HMAC keys
/// for different features (e.g. password hashing vs. blind indexing).
/// </summary>
internal static class PepperKeyDerivation
{
    // === CONSTANTS === /* */
    /// <summary>Size of every derived sub-key in bytes (256-bit).</summary>
    public const int SubKeySize = 32;
    /* */

    // === PURPOSES === /* */
    /// <summary>HKDF info label for the HMAC pre-hash step of <c>HashService</c>.</summary>
    public static readonly byte[] HashPurpose = Encoding.ASCII.GetBytes("OcclusionGlitch.Cryptography/pepper/hash/v1");
    /// <summary>HKDF info label for <c>BlindIndexService</c>.</summary>
    public static readonly byte[] BlindIndexPurpose = Encoding.ASCII.GetBytes("OcclusionGlitch.Cryptography/pepper/blind-index/v1");
    /* */

    // === CLIENT METHODS === /* */
    /// <summary>
    /// Derives a <see cref="SubKeySize"/>-byte sub-key bound to the given purpose.
    /// The caller owns the returned array and is responsible for zeroing it.
    /// </summary>
    /// <param name="pepper">The raw pepper key material (input keying material).</param>
    /// <param name="purpose">The purpose label used as HKDF <c>info</c>.</param>
    public static byte[] DeriveSubKey(ReadOnlySpan<byte> pepper, ReadOnlySpan<byte> purpose)
    {
        byte[] subKey = new byte[SubKeySize];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, pepper, subKey, ReadOnlySpan<byte>.Empty, purpose);
        return subKey;
    }
    /* */
}
