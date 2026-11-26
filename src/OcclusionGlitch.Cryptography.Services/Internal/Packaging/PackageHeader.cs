using OcclusionGlitch.Cryptography.Contracts.Exceptions;

namespace OcclusionGlitch.Cryptography.Services.Internal.Packaging;

/// <summary>
/// Shared helpers for the metadata header used by every package in the system (cipher, hash and blind index).
/// Layout: [strategyId (1 byte)] [key version (2 bytes, big-endian)] [payload...], encoded as Base64.
/// </summary>
internal static class PackageHeader
{
    // === CONSTANTS === /* */
    /// <summary>Size of the header in raw bytes: 1 byte strategy ID + 2 bytes key version.</summary>
    public const int Size = 3;
    /// <summary>Size of the header in Base64 characters (3 bytes encode to exactly 4 characters).</summary>
    public const int Base64Size = 4;
    /* */

    // === CLIENT METHODS === /* */
    /// <summary>Writes the strategy ID and key version into the first <see cref="Size"/> bytes of the package.</summary>
    public static void Write(Span<byte> package, byte strategyId, ushort keyVersion)
    {
        package[0] = strategyId;
        package[1] = (byte)(keyVersion >> 8);
        package[2] = (byte)(keyVersion & 0xFF);
    }

    /// <summary>Reads the strategy ID from the package header.</summary>
    public static byte ReadStrategyId(ReadOnlySpan<byte> package) => package[0];

    /// <summary>Reads the key version from the package header.</summary>
    public static ushort ReadKeyVersion(ReadOnlySpan<byte> package) => (ushort)((package[1] << 8) | package[2]);

    /// <summary>
    /// Decodes a Base64 package and verifies it is long enough to contain the header.
    /// Payload length is validated by each service, since it depends on the strategy.
    /// </summary>
    /// <exception cref="GlitchCryptException">Thrown if the input is empty, not valid Base64, or shorter than the header.</exception>
    public static byte[] Decode(string base64Package)
    {
        if (string.IsNullOrWhiteSpace(base64Package))
            throw new GlitchCryptException("Package cannot be null or empty.");

        byte[] package;
        try { package = Convert.FromBase64String(base64Package); }
        catch (FormatException) { throw new GlitchCryptException("Invalid package format. Must be a valid Base64 string."); }

        if (package.Length < Size)
            throw new GlitchCryptException("Package is too short to contain the metadata header.");
        return package;
    }

    /// <summary>
    /// Returns the Base64-encoded header (<see cref="Base64Size"/> characters) of a decoded package. 
    /// Built from the bytes rather than sliced from the input string, so it is correct even if the input contained whitespace.
    /// </summary>
    public static string GetBase64Header(ReadOnlySpan<byte> package) => Convert.ToBase64String(package.Slice(0, Size));
    /* */
}
