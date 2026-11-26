namespace OcclusionGlitch.Cryptography.Tests.BlindIndex;

/// <summary>
/// Known-answer tests that pin the stored blind index format. If they fail, indices stored by an earlier build can no longer
/// be found — do NOT update the expected values unless the format change is intentional (and then add a new strategy ID).
/// </summary>
/// <remarks>
/// Keys: <see cref="TestKeyProvider.Golden"/> (pepper = 0xA0..0xBF). The vectors were computed independently with the Python
/// standard library (HKDF-SHA256 per RFC 5869 + HMAC-SHA256/SHA512) from the documented format, not by this library.
/// </remarks>
public class BlindIndexGoldenVectorTests
{
    // === TESTS === /* */
    [Theory]
    [InlineData("user@example.com", 1, 1, false, "AQABHN1jWyxyVinnKG8jb8+ZvGuFM164IXtr19wj7MtbE3k=")]
    [InlineData("user@example.com", 2, 1, false, "AgABHN1jWyxyVinnKG8jb8+ZvA==")]
    [InlineData("user@example.com", 3, 1, false, "AwABphYbHuG/DzPf8p/x9HPTQzrufLMrsDbIDmKDQ/saVbqsf760apd/WYmIZA2PmgzLKK5DxZq72VyySDhVGPf/2A==")] // HMAC-SHA512
    [InlineData("  User@Example.COM \t", 3, 1, true, "AwABphYbHuG/DzPf8p/x9HPTQzrufLMrsDbIDmKDQ/saVbqsf760apd/WYmIZA2PmgzLKK5DxZq72VyySDhVGPf/2A==")]
    [InlineData("user@example.com", 2, 7, false, "AgAHHN1jWyxyVinnKG8jb8+ZvA==")]                        // big-endian key version in header
    [InlineData("  User@Example.COM \t", 2, 1, true, "AgABHN1jWyxyVinnKG8jb8+ZvA==")]                    // normalized == exact lower-case
    [InlineData("\u041F\u0440\u0438\u0432\u0456\u0442   \u0421\u0412\u0406\u0422", 2, 1, true, "AgABAB9NH27CNZvECmjF52utfQ==")] // Привіт   СВІТ
    [InlineData("\u043F\u0440\u0438\u0432\u0456\u0442 \u0441\u0432\u0456\u0442", 2, 1, false, "AgABAB9NH27CNZvECmjF52utfQ==")]   // привіт світ
    [InlineData("e\u0301", 2, 1, false, "AgABBLGMLvxy5fZ42xW47rGLvA==")]                                 // NFD
    [InlineData("\u00E9", 2, 1, false, "AgABBLGMLvxy5fZ42xW47rGLvA==")]                                  // NFC
    [InlineData("us\u200Ber@exam\u00ADple.com\uFEFF", 2, 1, true, "AgABHN1jWyxyVinnKG8jb8+ZvA==")]       // zero-width space, soft hyphen, BOM removed
    [InlineData("\u200B user@example.com \u200D", 2, 1, true, "AgABHN1jWyxyVinnKG8jb8+ZvA==")]           // invisible chars around whitespace
    public void CreateIndex_MatchesKnownVector(string text, byte strategyId, ushort pepperVersion, bool normalize, string expected)
    {
        var service = TestServices.BlindIndex(o => { o.TargetBlindIndexStrategyId = strategyId; o.TargetPepperKeyVersion = pepperVersion; }, TestKeyProvider.Golden());

        Assert.Equal(expected, service.CreateIndex(text, normalize));
        Assert.Equal(expected, service.CreateSearchIndices(text, normalize)[0]);
    }
    /* */
}
