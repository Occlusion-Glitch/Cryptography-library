using OcclusionGlitch.Cryptography.Services.Internal.Enums;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using System.Security.Cryptography;

namespace OcclusionGlitch.Cryptography.Tests.Encryption.Strategies;

/// <summary>Strategy 1: AES-128-GCM, HKDF-SHA256. Inherits all contract tests from <see cref="EncryptionTestBase"/>.</summary>
public class EncryptionStrategy1AesGcm128Tests() : EncryptionTestBase(1)
{
    // === TESTS === /* */
    [Fact]
    public void Strategy_MatchesSpecification()
    {
        var strategy = EncryptionStrategyProvider.GetStrategy(1);

        Assert.Equal(CipherEngineType.AesGcm, strategy.EngineType);
        Assert.Equal(HashAlgorithmName.SHA256, strategy.KdfHashAlgorithm);
        Assert.Equal(128 / 8, strategy.KeySize);
        Assert.Equal(128 / 8, strategy.TagSize);
        Assert.Equal(96 / 8, strategy.NonceSize);
        Assert.Equal(128 / 8, strategy.SaltSize);
    }
    /* */
}
