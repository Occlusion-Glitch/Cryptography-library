namespace OcclusionGlitch.Cryptography.Tests.Common;

/// <summary>
/// Assertions over the shared package layout: [strategyId (1 byte)] [key version (2 bytes, big-endian)] [payload], Base64-encoded.
/// </summary>
internal static class PackageAssert
{
    // === CONSTANTS === /* */
    public const int HeaderSize = 3;
    /* */

    // === CLIENT METHODS === /* */
    public static (byte StrategyId, ushort KeyVersion) ReadHeader(string package)
    {
        var bytes = Convert.FromBase64String(package);
        return (bytes[0], (ushort)((bytes[1] << 8) | bytes[2]));
    }

    public static void HasHeader(string package, byte expectedStrategyId, ushort expectedKeyVersion)
    {
        var (strategyId, keyVersion) = ReadHeader(package);
        Assert.Equal(expectedStrategyId, strategyId);
        Assert.Equal(expectedKeyVersion, keyVersion);
    }

    public static void HasByteLength(string package, int expectedLength)
        => Assert.Equal(expectedLength, Convert.FromBase64String(package).Length);

    /// <summary>Returns the package from <paramref name="indices"/> whose header carries <paramref name="keyVersion"/>.</summary>
    public static string WithKeyVersion(IEnumerable<string> packages, ushort keyVersion)
        => packages.FirstOrDefault(p => ReadHeader(p).KeyVersion == keyVersion)
           ?? throw new Xunit.Sdk.XunitException($"No package with key version {keyVersion} was found.");

    /// <summary>Flips one bit in the decoded package at <paramref name="index"/> (negative = from the end) and re-encodes it.</summary>
    public static string FlipBit(string package, int index)
    {
        var bytes = Convert.FromBase64String(package);
        bytes[index < 0 ? bytes.Length + index : index] ^= 0x01;
        return Convert.ToBase64String(bytes);
    }
    /* */
}
