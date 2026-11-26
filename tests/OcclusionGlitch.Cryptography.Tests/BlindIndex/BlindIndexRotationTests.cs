using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.BlindIndex;

/// <summary>
/// Rotation: records indexed with an outdated (strategy, pepper) pair stay findable through <c>LegacyBlindIndexVersions</c>
/// and are flagged for re-indexing.
/// </summary>
public class BlindIndexRotationTests
{
    // === HELPERS === /* */
    private static BlindIndexService Service(byte strategyId, ushort pepperKeyVersion, params (byte StrategyId, ushort PepperKeyVersion)[] legacy)
        => TestServices.BlindIndex(o =>
        {
            o.TargetBlindIndexStrategyId = strategyId;
            o.TargetPepperKeyVersion = pepperKeyVersion;
            o.LegacyBlindIndexVersions = legacy
                .Select(l => new BlindIndexVersionOptions { StrategyId = l.StrategyId, PepperKeyVersion = l.PepperKeyVersion })
                .ToArray();
        });
    /* */

    // === TESTS === /* */
    [Fact]
    public void Search_FindsRecordsIndexedWithLegacyStrategyAndPepper()
    {
        // Record was indexed while the target was (strategy 1, pepper 5); the target moved to (strategy 2, pepper 6)
        var storedIndex = Service(1, 5).CreateIndex("user@example.com");
        var service = Service(2, 6, legacy: (1, 5));

        var indices = service.CreateSearchIndices("user@example.com");

        Assert.Equal(2, indices.Count);
        Assert.Equal(service.CreateIndex("user@example.com"), indices[0]); // target index first
        Assert.Contains(storedIndex, indices);
        Assert.True(service.RequiresRotation(storedIndex));
        Assert.False(service.RequiresRotation(indices[0]));
    }

    [Fact]
    public void Search_SkipsDuplicateLegacyPairsAndTheTargetPair()
    {
        var service = Service(2, 1, legacy: [(2, 1) /* same as target */, (1, 1), (1, 1) /* duplicate */]);

        var indices = service.CreateSearchIndices("value");

        Assert.Equal(2, indices.Count);
        Assert.Equal(indices.Count, indices.Distinct().Count());
    }

    [Theory]
    [InlineData("")]
    [InlineData("NotBase64!")]
    [InlineData("AgABAAAA")] // valid header (strategy 2), but payload too short
    [InlineData("/wABAAAA")] // unknown strategy 255
    public void RequiresRotation_ThrowsOnInvalidIndex(string invalid)
        => Assert.Throws<GlitchCryptException>(() => Service(2, 1).RequiresRotation(invalid));
    /* */
}
