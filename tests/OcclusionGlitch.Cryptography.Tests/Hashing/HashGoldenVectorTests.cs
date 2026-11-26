namespace OcclusionGlitch.Cryptography.Tests.Hashing;

/// <summary>
/// Known-answer tests that pin the stored hash format. If they fail, hashes stored by an earlier build no longer verify —
/// do NOT update the expected values unless the format change is intentional (and then add a new strategy ID).
/// </summary>
/// <remarks>
/// Keys: <see cref="TestKeyProvider.Golden"/> (pepper = 0xA0..0xBF).
/// <list type="bullet">
/// <item>PBKDF2 vectors were computed independently with the Python standard library (HKDF-SHA256, HMAC-SHA256, PBKDF2-HMAC-SHA256).</item>
/// <item>The Argon2id vector is a regression vector produced by this library (the random salt is embedded).</item>
/// </list>
/// </remarks>
public class HashGoldenVectorTests
{
    // === TESTS === /* */
    [Theory]
    // PBKDF2 (independent vectors; passwords are NFKC-normalized)
    [InlineData(1, "correct horse", "AQABEBESExQVFhcYGRobHB0eH3vnG8V60uQSnDwjdsUlwT0CiM1ZDUsNfhzbCCNt8RmL")]
    [InlineData(1, "\uFF43orrect horse", "AQABEBESExQVFhcYGRobHB0eH3vnG8V60uQSnDwjdsUlwT0CiM1ZDUsNfhzbCCNt8RmL")] // full-width 'c'
    [InlineData(1, "coffee", "AQABEBESExQVFhcYGRobHB0eHwm2z0pupQcm4dOB8xxrawnSl1FDCg+CqaFCLK6Sy8bm")]
    [InlineData(1, "co\uFB00ee", "AQABEBESExQVFhcYGRobHB0eHwm2z0pupQcm4dOB8xxrawnSl1FDCg+CqaFCLK6Sy8bm")]     // 'ff' ligature
    // Argon2id (regression vector)
    [InlineData(20, "correct horse", "FAABfPIvSuPGKdac7LzM7630F3bHSRpcIe7GAVnjVIwmIR+JhJQElgmftDIqBF6X5196")]
    public void Verify_MatchesKnownVector(byte strategyId, string password, string storedHash)
    {
        var service = TestServices.Hashing(o => { o.TargetHashStrategyId = strategyId; o.TargetPepperKeyVersion = 1; }, TestKeyProvider.Golden());

        var (isMatch, requiresRotation) = service.Verify(password, storedHash);
        Assert.True(isMatch);
        Assert.False(requiresRotation);
        Assert.False(service.Verify(password + "!", storedHash).IsMatch);
        Assert.False(service.Verify(password.ToUpperInvariant(), storedHash).IsMatch); // case is preserved
    }
    /* */
}
