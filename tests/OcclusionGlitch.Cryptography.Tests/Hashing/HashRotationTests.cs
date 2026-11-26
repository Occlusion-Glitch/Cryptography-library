using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.Hashing;

/// <summary>
/// Rotation: hashes created with an outdated strategy or pepper version still verify and are flagged for re-hashing.
/// </summary>
public class HashRotationTests
{
    // === HELPERS === /* */
    private static HashService Service(byte strategyId, ushort pepperKeyVersion)
        => TestServices.Hashing(o => { o.TargetHashStrategyId = strategyId; o.TargetPepperKeyVersion = pepperKeyVersion; });
    /* */

    // === TESTS === /* */
    [Fact]
    public void RequiresRotation_DetectsStrategyAndPepperChanges()
    {
        var hash = Service(1, 1).Hash("password");

        Assert.False(Service(1, 1).RequiresRotation(hash));
        Assert.True(Service(20, 1).RequiresRotation(hash));
        Assert.True(Service(1, 2).RequiresRotation(hash));
    }

    [Fact]
    public void Verify_LegacyHash_MatchesAndFlagsRotation_AfterStrategyUpgrade()
    {
        var pbkdf2Hash = Service(1, 1).Hash("Password123");
        var upgraded = Service(20, 1); // PBKDF2 -> Argon2id

        var (isMatch, requiresRotation) = upgraded.Verify("Password123", pbkdf2Hash);

        Assert.True(isMatch);
        Assert.True(requiresRotation);
        Assert.False(upgraded.RequiresRotation(upgraded.Hash("Password123")));
    }

    [Theory]
    [InlineData("")]
    [InlineData("NotBase64!")]
    [InlineData("AQABAAAA")] // valid header (strategy 1), wrong length
    [InlineData("/wABAAAA")] // unknown strategy 255
    public void RequiresRotation_ThrowsOnInvalidPackage(string invalid)
        => Assert.Throws<GlitchCryptException>(() => Service(1, 1).RequiresRotation(invalid));
    /* */
}
