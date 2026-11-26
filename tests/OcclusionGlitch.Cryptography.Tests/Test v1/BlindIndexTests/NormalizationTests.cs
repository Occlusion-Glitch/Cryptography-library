using Microsoft.Extensions.Options;
using Moq;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.BlindIndexTests;

public class NormalizationTests
{
    // === HELPERS === /* */
    private static BlindIndexService CreateService(GlitchCryptOptions? options = null)
    {
        var keyProvider = new Mock<IKeyProvider>();
        keyProvider.Setup(k => k.GetPepperKey(It.IsAny<ushort>())).Returns((ushort v) => Enumerable.Range(v, 32).Select(i => (byte)i).ToArray());
        return new BlindIndexService(Options.Create(options ?? new GlitchCryptOptions()), keyProvider.Object);
    }
    private static string Index(string text, bool normalize) => CreateService().GenerateTargetBlindIndex(text, normalize).FullBlindIndex;
    /* */

    // === TESTS === /* */
    [Theory]
    [InlineData("user@example.com", "USER@EXAMPLE.COM")]
    [InlineData("user@example.com", "  user@example.com  ")]
    [InlineData("john smith", "John \t\r\n  Smith")]
    [InlineData("user", "ＵＳＥＲ")]          // full-width "ＵＳＥＲ" folds via NFKC
    [InlineData("école", "ÉCOLE")]                // NFD + upper-case
    public void Normalize_True_ProducesSameIndexForEquivalentInputs(string canonical, string variant)
        => Assert.Equal(Index(canonical, normalize: true), Index(variant, normalize: true));

    [Theory]
    [InlineData("user@example.com", "USER@EXAMPLE.COM")]
    [InlineData("user@example.com", " user@example.com")]
    public void Normalize_False_IsExactMatch(string a, string b)
        => Assert.NotEqual(Index(a, normalize: false), Index(b, normalize: false));

    [Theory]
    [InlineData("user@example.com", "user​@example.com")]      // zero-width space
    [InlineData("user@example.com", "user@exam­ple.com")]      // soft hyphen
    [InlineData("user@example.com", "﻿user@example.com")]      // BOM
    [InlineData("user@example.com", "‎user@example.com‏")] // bidi marks
    [InlineData("john smith", "john ​ smith")]                 // invisible char inside a whitespace run
    public void Normalize_True_RemovesInvisibleFormatCharacters(string canonical, string variant)
        => Assert.Equal(Index(canonical, normalize: true), Index(variant, normalize: true));

    [Fact]
    public void Normalize_False_KeepsInvisibleFormatCharacters()
        => Assert.NotEqual(Index("user@example.com", normalize: false), Index("user​@example.com", normalize: false));

    [Fact]
    public void Normalize_True_ThrowsWhenOnlyInvisibleCharacters()
        => Assert.Throws<OcclusionGlitch.Cryptography.Contracts.Exceptions.GlitchCryptException>(() => Index("​‍﻿", normalize: true));

    [Fact]
    public void Normalize_DoesNotMergeInnerWords()
        => Assert.NotEqual(Index("john smith", normalize: true), Index("johnsmith", normalize: true));

    [Fact]
    public void Search_WithNormalize_MatchesStoredNormalizedIndex_IncludingLegacyVersions()
    {
        // Record indexed with legacy (strategy 1, pepper 3), normalized
        var stored = CreateService(new GlitchCryptOptions { TargetBlindIndexStrategyId = 1, TargetPepperKeyVersion = 3 })
            .GenerateTargetBlindIndex("User@Example.com", normalize: true).FullBlindIndex;

        var search = CreateService(new GlitchCryptOptions
        {
            TargetBlindIndexStrategyId = 2,
            TargetPepperKeyVersion = 4,
            LegacyBlindIndexVersions = [new BlindIndexVersionOptions { StrategyId = 1, PepperKeyVersion = 3 }]
        }).GenerateSearchIndices("  USER@example.COM ", normalize: true);

        Assert.Contains(search.AllFullIndices, i => i.FullBlindIndex == stored);
    }
    /* */
}
