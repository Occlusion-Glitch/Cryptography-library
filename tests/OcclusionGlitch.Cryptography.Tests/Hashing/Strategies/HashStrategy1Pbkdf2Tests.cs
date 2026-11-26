using OcclusionGlitch.Cryptography.Services.Internal.Enums;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using System.Security.Cryptography;

namespace OcclusionGlitch.Cryptography.Tests.Hashing.Strategies;

/// <summary>Strategy 1: PBKDF2-HMAC-SHA256, 600 000 iterations. Inherits all contract tests from <see cref="HashTestBase"/>.</summary>
public class HashStrategy1Pbkdf2Tests() : HashTestBase(1)
{
    // === TESTS === /* */
    [Fact]
    public void Strategy_MatchesSpecification()
    {
        var strategy = HashStrategyProvider.GetStrategy(1);

        // OWASP recommendation for PBKDF2-HMAC-SHA256
        Assert.Equal(HasherEngineType.PBKDF2, strategy.HashEngineType);
        Assert.Equal(HashAlgorithmName.SHA256, strategy.HashAlgorithm);
        Assert.Equal(600_000, strategy.Iterations);
        Assert.Equal(256 / 8, strategy.HashSize);
        Assert.Equal(128 / 8, strategy.SaltSize);
        Assert.Null(strategy.Argon2);
    }
    /* */
}
