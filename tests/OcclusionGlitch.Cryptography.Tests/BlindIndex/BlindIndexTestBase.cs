using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using OcclusionGlitch.Cryptography.Services.Internal.Snapshots;

namespace OcclusionGlitch.Cryptography.Tests.BlindIndex;

/// <summary>
/// Contract tests that every blind index strategy must pass. Each strategy gets a subclass in <c>Strategies/</c>.
/// Package layout: [strategyId (1 byte)] [pepper key version (2 bytes)] [truncated HMAC], Base64-encoded.
/// </summary>
public abstract class BlindIndexTestBase
{
    // === PROPERTIES === /* */
    protected const ushort _keyVersion = 1;
    protected readonly byte _strategyId;
    internal readonly BlindIndexStrategySnapshot _strategy;
    protected readonly BlindIndexService _service;
    /* */

    // === CONSTRUCTORS === /* */
    protected BlindIndexTestBase(byte strategyId)
    {
        _strategyId = strategyId;
        _strategy = BlindIndexStrategyProvider.GetStrategy(strategyId);
        _service = Service();
    }
    /* */

    // === HELPERS === /* */
    /// <summary>Target = (strategy under test, pepper 1); optional legacy pairs use the same strategy with the given pepper versions.</summary>
    protected BlindIndexService Service(params ushort[] legacyPepperVersions)
        => TestServices.BlindIndex(o =>
        {
            o.TargetBlindIndexStrategyId = _strategyId;
            o.TargetPepperKeyVersion = _keyVersion;
            o.LegacyBlindIndexVersions = legacyPepperVersions
                .Select(v => new BlindIndexVersionOptions { StrategyId = _strategyId, PepperKeyVersion = v })
                .ToArray();
        });
    /* */

    // === TESTS (CREATE INDEX) === /* */
    [Fact]
    public void CreateIndex_ProducesExpectedPackage()
    {
        var index = _service.CreateIndex("hello-world");

        PackageAssert.HasHeader(index, _strategyId, _keyVersion);
        PackageAssert.HasByteLength(index, PackageAssert.HeaderSize + _strategy.OutputSize);
        Assert.False(_service.RequiresRotation(index));
    }

    [Fact]
    public void CreateIndex_IsDeterministic()
        => Assert.Equal(_service.CreateIndex("user@example.com"), _service.CreateIndex("user@example.com"));

    [Fact]
    public void CreateIndex_DiffersForDifferentInput()
        => Assert.NotEqual(_service.CreateIndex("user1@example.com"), _service.CreateIndex("user2@example.com"));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void CreateIndex_Throws_WhenInputIsInvalid(string? invalidText)
        => Assert.Throws<GlitchCryptException>(() => _service.CreateIndex(invalidText!));
    /* */

    // === TESTS (SEARCH) === /* */
    [Fact]
    public void CreateSearchIndices_ReturnsTargetFirst_ThenLegacyVersions()
    {
        var service = Service(legacyPepperVersions: [99, 98]);

        var indices = service.CreateSearchIndices("some-data");

        Assert.Equal(3, indices.Count);
        Assert.Equal(service.CreateIndex("some-data"), indices[0]);
        Assert.All(indices, index => PackageAssert.HasByteLength(index, PackageAssert.HeaderSize + _strategy.OutputSize));

        var legacy99 = PackageAssert.WithKeyVersion(indices, 99);
        var legacy98 = PackageAssert.WithKeyVersion(indices, 98);
        PackageAssert.HasHeader(legacy99, _strategyId, 99);
        Assert.False(service.RequiresRotation(indices[0]));
        Assert.True(service.RequiresRotation(legacy99));
        Assert.True(service.RequiresRotation(legacy98));
    }

    [Fact]
    public void CreateSearchIndices_WithoutLegacyVersions_ReturnsOnlyTargetIndex()
        => Assert.Equal([_service.CreateIndex("value")], _service.CreateSearchIndices("value"));
    /* */
}
