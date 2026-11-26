using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using System.Security.Cryptography;

namespace OcclusionGlitch.Cryptography.Tests.BlindIndex.Strategies;

/// <summary>Strategy 3: full-length HMAC-SHA512 (64 bytes). Inherits all contract tests from <see cref="BlindIndexTestBase"/>.</summary>
public class BlindIndexStrategy3HmacSha512Tests() : BlindIndexTestBase(3)
{
    // === TESTS === /* */
    [Fact]
    public void Strategy_MatchesSpecification()
    {
        var strategy = BlindIndexStrategyProvider.GetStrategy(3);

        Assert.Equal(HashAlgorithmName.SHA512, strategy.HashAlgorithm);
        Assert.Equal(512 / 8, strategy.OutputSize);
    }

    [Fact]
    public void CreateIndex_Is92Base64Characters()
        => Assert.Equal(92, _service.CreateIndex("hello-world").Length); // 3 + 64 = 67 bytes -> 92 Base64 chars (with padding)
    /* */
}
