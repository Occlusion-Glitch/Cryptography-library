using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.Common;

/// <summary>
/// Creates services under test with inline options. Keys default to <see cref="TestKeyProvider.PerVersion"/>.
/// </summary>
internal static class TestServices
{
    // === CLIENT METHODS === /* */
    public static IOptions<GlitchCryptOptions> CreateOptions(Action<GlitchCryptOptions>? configure = null)
    {
        var options = new GlitchCryptOptions();
        configure?.Invoke(options);
        return Options.Create(options);
    }

    public static EncryptionService Encryption(Action<GlitchCryptOptions>? configure = null, IKeyProvider? keys = null)
        => new(CreateOptions(configure), keys ?? TestKeyProvider.PerVersion());

    public static HashService Hashing(Action<GlitchCryptOptions>? configure = null, IKeyProvider? keys = null)
        => new(CreateOptions(configure), keys ?? TestKeyProvider.PerVersion());

    public static BlindIndexService BlindIndex(Action<GlitchCryptOptions>? configure = null, IKeyProvider? keys = null)
        => new(CreateOptions(configure), keys ?? TestKeyProvider.PerVersion());
    /* */
}
