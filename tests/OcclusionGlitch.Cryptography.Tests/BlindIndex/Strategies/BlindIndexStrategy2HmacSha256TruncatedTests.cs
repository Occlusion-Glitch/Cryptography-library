using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using System.Security.Cryptography;

namespace OcclusionGlitch.Cryptography.Tests.BlindIndex.Strategies;

/// <summary>Strategy 2: HMAC-SHA256 truncated to 128 bits (16 bytes). Inherits all contract tests from <see cref="BlindIndexTestBase"/>.</summary>
public class BlindIndexStrategy2HmacSha256TruncatedTests() : BlindIndexTestBase(2)
{
    // === TESTS === /* */
    [Fact]
    public void Strategy_MatchesSpecification()
    {
        var strategy = BlindIndexStrategyProvider.GetStrategy(2);

        Assert.Equal(HashAlgorithmName.SHA256, strategy.HashAlgorithm);
        Assert.Equal(128 / 8, strategy.OutputSize);
    }

    [Fact]
    public void CreateIndex_Is28Base64Characters()
        => Assert.Equal(28, _service.CreateIndex("hello-world").Length); // 3 + 16 = 19 bytes -> 28 Base64 chars (with padding)
    /* */
}
