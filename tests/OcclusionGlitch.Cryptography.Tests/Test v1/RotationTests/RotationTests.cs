using Microsoft.Extensions.Options;
using Moq;
using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.RotationTests;

public class RotationTests
{
    // === HELPERS === /* */
    private static IKeyProvider CreateKeyProvider()
    {
        var mock = new Mock<IKeyProvider>();
        // Different (but deterministic) key material per version; fresh copy each call because services zero it
        mock.Setup(k => k.GetPepperKey(It.IsAny<ushort>())).Returns((ushort v) => Enumerable.Repeat((byte)v, 32).ToArray());
        mock.Setup(k => k.GetEncryptionKey(It.IsAny<ushort>())).Returns((ushort v) => Enumerable.Repeat((byte)v, 32).ToArray());
        return mock.Object;
    }
    private static BlindIndexService BlindIndex(GlitchCryptOptions o) => new(Options.Create(o), CreateKeyProvider());
    private static EncryptionService Encryption(GlitchCryptOptions o) => new(Options.Create(o), CreateKeyProvider());
    private static HashService Hash(GlitchCryptOptions o) => new(Options.Create(o), CreateKeyProvider());
    /* */

    // === BLIND INDEX === /* */
    [Fact]
    public void BlindIndex_Search_FindsRecordsIndexedWithLegacyStrategyAndPepper()
    {
        // Record was indexed while target was (strategy 1, pepper 5)
        var oldService = BlindIndex(new GlitchCryptOptions { TargetBlindIndexStrategyId = 1, TargetPepperKeyVersion = 5 });
        var storedIndex = oldService.GenerateTargetBlindIndex("user@example.com").FullBlindIndex;

        // Target moved to (strategy 2, pepper 6), old pair kept as legacy
        var newService = BlindIndex(new GlitchCryptOptions
        {
            TargetBlindIndexStrategyId = 2,
            TargetPepperKeyVersion = 6,
            LegacyBlindIndexVersions = [new BlindIndexVersionOptions { StrategyId = 1, PepperKeyVersion = 5 }]
        });
        var search = newService.GenerateSearchIndices("user@example.com");

        Assert.Equal(2, search.AllFullIndices.Length);
        Assert.True(search.RequiresRotation);
        Assert.False(search.TargetBlindIndex.RequiresRotation);
        Assert.Contains(search.AllFullIndices, i => i.FullBlindIndex == storedIndex && i.RequiresRotation);
        Assert.True(newService.RequiresRotation(storedIndex));
        Assert.False(newService.RequiresRotation(search.TargetBlindIndex.FullBlindIndex));
    }

    [Fact]
    public void BlindIndex_Search_SkipsDuplicatesAndTargetPair()
    {
        var service = BlindIndex(new GlitchCryptOptions
        {
            TargetBlindIndexStrategyId = 2,
            TargetPepperKeyVersion = 1,
            LegacyBlindIndexVersions =
            [
                new BlindIndexVersionOptions { StrategyId = 2, PepperKeyVersion = 1 }, // same as target
                new BlindIndexVersionOptions { StrategyId = 1, PepperKeyVersion = 1 },
                new BlindIndexVersionOptions { StrategyId = 1, PepperKeyVersion = 1 }  // duplicate
            ]
        });

        var search = service.GenerateSearchIndices("value");

        Assert.Equal(2, search.AllFullIndices.Length);
        Assert.Equal(search.AllFullIndices.Length, search.AllFullIndices.Select(i => i.FullBlindIndex).Distinct().Count());
    }

    [Fact]
    public void BlindIndex_Search_WithoutLegacyVersions_DoesNotRequireRotation()
    {
        var search = BlindIndex(new GlitchCryptOptions()).GenerateSearchIndices("value");

        Assert.Single(search.AllFullIndices);
        Assert.False(search.RequiresRotation);
    }

    [Theory]
    [InlineData("")]
    [InlineData("NotBase64!")]
    [InlineData("AgABAAAA")] // valid header (strategy 2), but payload too short
    [InlineData("/wABAAAA")] // unknown strategy 255
    public void BlindIndex_RequiresRotation_ThrowsOnInvalidIndex(string invalid)
        => Assert.Throws<GlitchCryptException>(() => BlindIndex(new GlitchCryptOptions()).RequiresRotation(invalid));
    /* */

    // === ENCRYPTION === /* */
    [Fact]
    public void Encryption_RequiresRotation_DetectsStrategyAndKeyChanges()
    {
        var cipher = Encryption(new GlitchCryptOptions { TargetEncryptionStrategyId = 2, TargetEncryptionKeyVersion = 1 }).EncryptTarget("data").FullCipher;

        Assert.False(Encryption(new GlitchCryptOptions { TargetEncryptionStrategyId = 2, TargetEncryptionKeyVersion = 1 }).RequiresRotation(cipher));
        Assert.True(Encryption(new GlitchCryptOptions { TargetEncryptionStrategyId = 20, TargetEncryptionKeyVersion = 1 }).RequiresRotation(cipher));
        Assert.True(Encryption(new GlitchCryptOptions { TargetEncryptionStrategyId = 2, TargetEncryptionKeyVersion = 2 }).RequiresRotation(cipher));
    }

    [Theory]
    [InlineData("")]
    [InlineData("NotBase64!")]
    [InlineData("AgABAAAA")] // valid header (strategy 2), missing salt/nonce/tag
    public void Encryption_RequiresRotation_ThrowsOnInvalidPackage(string invalid)
        => Assert.Throws<GlitchCryptException>(() => Encryption(new GlitchCryptOptions()).RequiresRotation(invalid));
    /* */

    // === HASH === /* */
    [Fact]
    public void Hash_RequiresRotation_DetectsStrategyAndPepperChanges()
    {
        var hash = Hash(new GlitchCryptOptions { TargetHashStrategyId = 1, TargetPepperKeyVersion = 1 }).GenerateTargetHash("password").FullHash;

        Assert.False(Hash(new GlitchCryptOptions { TargetHashStrategyId = 1, TargetPepperKeyVersion = 1 }).RequiresRotation(hash));
        Assert.True(Hash(new GlitchCryptOptions { TargetHashStrategyId = 20, TargetPepperKeyVersion = 1 }).RequiresRotation(hash));
        Assert.True(Hash(new GlitchCryptOptions { TargetHashStrategyId = 1, TargetPepperKeyVersion = 2 }).RequiresRotation(hash));
    }

    [Theory]
    [InlineData("")]
    [InlineData("NotBase64!")]
    [InlineData("AQABAAAA")] // valid header (strategy 1), wrong length
    public void Hash_RequiresRotation_ThrowsOnInvalidPackage(string invalid)
        => Assert.Throws<GlitchCryptException>(() => Hash(new GlitchCryptOptions()).RequiresRotation(invalid));
    /* */
}
