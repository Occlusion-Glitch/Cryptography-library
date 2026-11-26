using OcclusionGlitch.Cryptography.Services.Internal.Enums;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using System.Security.Cryptography;

namespace OcclusionGlitch.Cryptography.Tests.Encryption.Strategies;

/// <summary>Strategy 3: AES-256-GCM, HKDF-SHA512. Inherits all contract tests from <see cref="EncryptionTestBase"/>.</summary>
public class EncryptionStrategy3AesGcm256Sha512Tests() : EncryptionTestBase(3)
{
    // === TESTS === /* */
    [Fact]
    public void Strategy_MatchesSpecification()
    {
        var strategy = EncryptionStrategyProvider.GetStrategy(3);

        Assert.Equal(CipherEngineType.AesGcm, strategy.EngineType);
        Assert.Equal(HashAlgorithmName.SHA512, strategy.KdfHashAlgorithm);
        Assert.Equal(256 / 8, strategy.KeySize);
        Assert.Equal(128 / 8, strategy.TagSize);
        Assert.Equal(96 / 8, strategy.NonceSize);
        Assert.Equal(128 / 8, strategy.SaltSize);
    }
    /* */
}
