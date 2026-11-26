using OcclusionGlitch.Cryptography.Contracts.Interfaces;

namespace OcclusionGlitch.Cryptography.Tests.Common;

/// <summary>
/// Configurable <see cref="IKeyProvider"/> for tests. Every call returns a fresh array.
/// </summary>
/// <param name="encryptionKey">Returns the encryption key for a version; defaults to <see cref="EncryptionKeyFor"/>.</param>
/// <param name="pepperKey">Returns the pepper key for a version; defaults to <see cref="PepperKeyFor"/>.</param>
internal sealed class TestKeyProvider(Func<ushort, byte[]>? encryptionKey = null, Func<ushort, byte[]>? pepperKey = null) : IKeyProvider
{
    // === FACTORIES === /* */
    /// <summary>Non-zero key material that differs per version and per purpose, so mixing up versions or keys fails tests.</summary>
    public static TestKeyProvider PerVersion() => new();

    /// <summary>The same key material for every version, so only the header binding can detect a tampered key version.</summary>
    public static TestKeyProvider SameKeyForAllVersions() => new(_ => Repeat(0x42), _ => Repeat(0x24));

    /// <summary>Fixed key material used by golden vectors: encryption key = 0x00..0x1F, pepper = 0xA0..0xBF (same for every version).</summary>
    public static TestKeyProvider Golden() => new(_ => Sequence(0x00), _ => Sequence(0xA0));
    /* */

    // === KEY MATERIAL === /* */
    public static byte[] EncryptionKeyFor(ushort version) => Sequence(version);
    public static byte[] PepperKeyFor(ushort version) => Sequence(version + 0x80);
    /* */

    // === IKeyProvider === /* */
    public byte[] GetEncryptionKey(ushort keyVersion) => (encryptionKey ?? EncryptionKeyFor)(keyVersion);
    public byte[] GetPepperKey(ushort keyVersion) => (pepperKey ?? PepperKeyFor)(keyVersion);
    /* */

    // === PRIVATE METHODS === /* */
    private static byte[] Sequence(int start) => Enumerable.Range(start, 32).Select(i => (byte)i).ToArray();
    private static byte[] Repeat(byte value) => Enumerable.Repeat(value, 32).ToArray();
    /* */
}
