using Microsoft.Extensions.Configuration;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;

namespace OcclusionGlitch.Cryptography.Sample.Infrastructure;

/// <summary>
/// Sample <see cref="IKeyProvider"/> that loads Base64 keys from the "Keys" configuration section once at startup.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Keys are cached and the same arrays are returned on every call. This is safe: the library only reads them and never wipes them.</item>
/// <item>A missing version throws; the library wraps the error into a <c>GlitchCryptException</c> with this exception as inner.</item>
/// <item>For a real application replace the configuration source with a secret store; the rest of the class stays the same.</item>
/// </list>
/// </remarks>
public sealed class ConfigurationKeyProvider(IConfiguration configuration) : IKeyProvider
{
    // === PRIVATE PROPERTIES === /* */
    private readonly IReadOnlyDictionary<ushort, byte[]> _encryptionKeys = LoadKeys(configuration.GetSection("Keys:Encryption"));
    private readonly IReadOnlyDictionary<ushort, byte[]> _pepperKeys = LoadKeys(configuration.GetSection("Keys:Pepper"));
    /* */

    // === CLIENT METHODS === /* */
    public byte[] GetEncryptionKey(ushort keyVersion)
        => _encryptionKeys.TryGetValue(keyVersion, out var key) ? key : throw new KeyNotFoundException($"Encryption key version {keyVersion} is not configured.");

    public byte[] GetPepperKey(ushort keyVersion)
        => _pepperKeys.TryGetValue(keyVersion, out var key) ? key : throw new KeyNotFoundException($"Pepper key version {keyVersion} is not configured.");
    /* */

    // === PRIVATE METHODS === /* */
    private static Dictionary<ushort, byte[]> LoadKeys(IConfigurationSection section)
        => section.GetChildren().ToDictionary(child => ushort.Parse(child.Key), child => Convert.FromBase64String(child.Value!));
    /* */
}
