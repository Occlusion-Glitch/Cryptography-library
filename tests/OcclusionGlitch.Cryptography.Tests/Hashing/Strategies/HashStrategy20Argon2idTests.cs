using OcclusionGlitch.Cryptography.Services.Internal.Enums;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;

namespace OcclusionGlitch.Cryptography.Tests.Hashing.Strategies;

/// <summary>Strategy 20: Argon2id, 32 MiB, 3 iterations, parallelism 1. Inherits all contract tests from <see cref="HashTestBase"/>.</summary>
public class HashStrategy20Argon2idTests() : HashTestBase(20)
{
    // === TESTS === /* */
    [Fact]
    public void Strategy_MatchesSpecification()
    {
        var strategy = HashStrategyProvider.GetStrategy(20);

        Assert.Equal(HasherEngineType.Argon2id, strategy.HashEngineType);
        Assert.Equal(3, strategy.Iterations);
        Assert.Equal(256 / 8, strategy.HashSize);
        Assert.Equal(128 / 8, strategy.SaltSize);
        Assert.NotNull(strategy.Argon2);
        Assert.Equal(32 * 1024, strategy.Argon2.Value.MemorySizeKb); // 32 MiB
        Assert.Equal(1, strategy.Argon2.Value.Parallelism);
    }
    /* */
}
