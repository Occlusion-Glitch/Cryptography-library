using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Options;

namespace OcclusionGlitch.Cryptography.Tests.BlindIndex;

/// <summary>
/// Normalization: with <c>normalize: true</c> (default) equivalent inputs produce the same index; with <c>false</c> the match is exact.
/// </summary>
public class BlindIndexNormalizationTests
{
    // === HELPERS === /* */
    private static string Index(string text, bool normalize) => TestServices.BlindIndex().CreateIndex(text, normalize);
    /* */

    // === NORMALIZE = TRUE === /* */
    [Theory]
    [InlineData("user@example.com", "USER@EXAMPLE.COM")]
    [InlineData("user@example.com", "  user@example.com  ")]
    [InlineData("john smith", "John \t\r\n  Smith")]
    [InlineData("user", "\uFF35\uFF33\uFF25\uFF32")]      // full-width "USER" folds via NFKC
    [InlineData("\u00E9cole", "E\u0301COLE")]            // NFD + upper-case
    public void Normalize_ProducesSameIndex_ForEquivalentInputs(string canonical, string variant)
        => Assert.Equal(Index(canonical, normalize: true), Index(variant, normalize: true));

    [Theory]
    [InlineData("user@example.com", "user\u200B@example.com")]       // zero-width space
    [InlineData("user@example.com", "user@exam\u00ADple.com")]       // soft hyphen
    [InlineData("user@example.com", "\uFEFFuser@example.com")]       // BOM
    [InlineData("user@example.com", "\u200Euser@example.com\u200F")] // bidi marks
    [InlineData("john smith", "john \u200B smith")]                  // invisible char inside a whitespace run
    public void Normalize_RemovesInvisibleFormatCharacters(string canonical, string variant)
        => Assert.Equal(Index(canonical, normalize: true), Index(variant, normalize: true));

    [Fact]
    public void Normalize_DoesNotMergeInnerWords()
        => Assert.NotEqual(Index("john smith", normalize: true), Index("johnsmith", normalize: true));

    [Fact]
    public void Normalize_Throws_WhenOnlyInvisibleCharacters()
        => Assert.Throws<GlitchCryptException>(() => Index("\u200B\u200D\uFEFF", normalize: true));

    [Fact]
    public void Normalize_IsTheDefault()
        => Assert.Equal(Index("User@Example.com", normalize: true), TestServices.BlindIndex().CreateIndex("User@Example.com"));
    /* */

    // === NORMALIZE = FALSE === /* */
    [Theory]
    [InlineData("user@example.com", "USER@EXAMPLE.COM")]
    [InlineData("user@example.com", " user@example.com")]
    [InlineData("user@example.com", "user\u200B@example.com")] // invisible characters are kept
    public void ExactMatch_DistinguishesCaseWhitespaceAndInvisibleCharacters(string a, string b)
        => Assert.NotEqual(Index(a, normalize: false), Index(b, normalize: false));
    /* */

    // === SEARCH === /* */
    [Fact]
    public void Search_WithNormalize_MatchesStoredNormalizedIndex_IncludingLegacyVersions()
    {
        // Record indexed with legacy (strategy 1, pepper 3), normalized
        var stored = TestServices.BlindIndex(o => { o.TargetBlindIndexStrategyId = 1; o.TargetPepperKeyVersion = 3; })
            .CreateIndex("User@Example.com", normalize: true);

        var indices = TestServices.BlindIndex(o =>
        {
            o.TargetBlindIndexStrategyId = 2;
            o.TargetPepperKeyVersion = 4;
            o.LegacyBlindIndexVersions = [new BlindIndexVersionOptions { StrategyId = 1, PepperKeyVersion = 3 }];
        }).CreateSearchIndices("  USER@example.COM ", normalize: true);

        Assert.Contains(stored, indices);
    }
    /* */
}
