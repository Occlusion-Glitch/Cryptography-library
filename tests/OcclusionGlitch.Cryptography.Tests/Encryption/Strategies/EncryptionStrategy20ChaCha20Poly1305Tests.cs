using OcclusionGlitch.Cryptography.Services.Internal.Enums;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using System.Security.Cryptography;

namespace OcclusionGlitch.Cryptography.Tests.Encryption.Strategies;

/// <summary>Strategy 20: ChaCha20-Poly1305, HKDF-SHA512. Inherits all contract tests from <see cref="EncryptionTestBase"/>.</summary>
public class EncryptionStrategy20ChaCha20Poly1305Tests() : EncryptionTestBase(20)
{
    // === TESTS === /* */
    [Fact]
    public void Strategy_MatchesSpecification()
    {
        var strategy = EncryptionStrategyProvider.GetStrategy(20);

        Assert.Equal(CipherEngineType.ChaCha20Poly1305, strategy.EngineType);
        Assert.Equal(HashAlgorithmName.SHA512, strategy.KdfHashAlgorithm);
        Assert.Equal(256 / 8, strategy.KeySize);
        Assert.Equal(128 / 8, strategy.TagSize);
        Assert.Equal(96 / 8, strategy.NonceSize);
        Assert.Equal(128 / 8, strategy.SaltSize);
    }
    /* */
}
