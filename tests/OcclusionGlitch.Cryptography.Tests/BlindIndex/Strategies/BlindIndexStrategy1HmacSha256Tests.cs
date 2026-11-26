using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using System.Security.Cryptography;

namespace OcclusionGlitch.Cryptography.Tests.BlindIndex.Strategies;

/// <summary>Strategy 1: full-length HMAC-SHA256 (32 bytes). Inherits all contract tests from <see cref="BlindIndexTestBase"/>.</summary>
public class BlindIndexStrategy1HmacSha256Tests() : BlindIndexTestBase(1)
{
    // === TESTS === /* */
    [Fact]
    public void Strategy_MatchesSpecification()
    {
        var strategy = BlindIndexStrategyProvider.GetStrategy(1);

        Assert.Equal(HashAlgorithmName.SHA256, strategy.HashAlgorithm);
        Assert.Equal(256 / 8, strategy.OutputSize);
    }
    /* */
}
