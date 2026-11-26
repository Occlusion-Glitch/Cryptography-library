using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.GoldenVectorTests;

/// <summary>
/// Known-answer tests that pin the persisted formats. If any of these fail, data stored by an earlier build can no longer
/// be read or found — do NOT update the expected values unless the format change is intentional (and then add a new strategy ID).
/// </summary>
/// <remarks>
/// Fixed key material: encryption key = 0x00..0x1F, pepper = 0xA0..0xBF (same for every version).
/// <list type="bullet">
/// <item>Blind index and PBKDF2 vectors were computed independently with the Python standard library
/// (HKDF-SHA256 per RFC 5869, HMAC-SHA256, PBKDF2-HMAC-SHA256) from the documented format, not by this library.</item>
/// <item>AES-GCM, ChaCha20-Poly1305 and Argon2id vectors are regression vectors produced by this library (random salt/nonce are embedded).</item>
/// </list>
/// </remarks>
public class GoldenVectorTests
{
    // === HELPERS === /* */
    private sealed class FixedKeyProvider : IKeyProvider
    {
        public byte[] GetEncryptionKey(ushort keyVersion) => Enumerable.Range(0x00, 32).Select(i => (byte)i).ToArray();
        public byte[] GetPepperKey(ushort keyVersion) => Enumerable.Range(0xA0, 32).Select(i => (byte)i).ToArray();
    }
    private static GlitchCryptOptions Options(Action<GlitchCryptOptions> configure)
    {
        var options = new GlitchCryptOptions();
        configure(options);
        return options;
    }
    private const string UnicodeText = "Привіт, світ! \U0001F510"; // "Привіт, світ! 🔐"
    /* */

    // === BLIND INDEX (independent vectors) === /* */
    [Theory]
    [InlineData("user@example.com", 1, 1, false, "AQABHN1jWyxyVinnKG8jb8+ZvGuFM164IXtr19wj7MtbE3k=")]
    [InlineData("user@example.com", 2, 1, false, "AgABHN1jWyxyVinnKG8jb8+ZvA==")]
    [InlineData("user@example.com", 2, 7, false, "AgAHHN1jWyxyVinnKG8jb8+ZvA==")]                        // big-endian key version in header
    [InlineData("  User@Example.COM \t", 2, 1, true, "AgABHN1jWyxyVinnKG8jb8+ZvA==")]                   // normalized == exact lower-case
    [InlineData("Привіт   СВІТ", 2, 1, true, "AgABAB9NH27CNZvECmjF52utfQ==")] // "Привіт   СВІТ"
    [InlineData("привіт світ", 2, 1, false, "AgABAB9NH27CNZvECmjF52utfQ==")]   // "привіт світ"
    [InlineData("é", 2, 1, false, "AgABBLGMLvxy5fZ42xW47rGLvA==")]                                // NFD
    [InlineData("é", 2, 1, false, "AgABBLGMLvxy5fZ42xW47rGLvA==")]                                 // NFC
    [InlineData("us​er@exam­ple.com﻿", 2, 1, true, "AgABHN1jWyxyVinnKG8jb8+ZvA==")]      // zero-width space, soft hyphen, BOM removed
    [InlineData("​ user@example.com ‍", 2, 1, true, "AgABHN1jWyxyVinnKG8jb8+ZvA==")]          // invisible chars around whitespace
    public void BlindIndex_MatchesKnownVector(string text, byte strategyId, ushort pepperVersion, bool normalize, string expected)
    {
        var service = new BlindIndexService(
            Microsoft.Extensions.Options.Options.Create(Options(o => { o.TargetBlindIndexStrategyId = strategyId; o.TargetPepperKeyVersion = pepperVersion; })),
            new FixedKeyProvider());

        Assert.Equal(expected, service.GenerateTargetBlindIndex(text, normalize).FullBlindIndex);
        Assert.Equal(expected, service.GenerateSearchIndices(text, normalize).TargetBlindIndex.FullBlindIndex);
    }
    /* */

    // === HASH === /* */
    [Theory]
    // PBKDF2 (independent vectors; passwords are NFKC-normalized)
    [InlineData(1, "correct horse", "AQABEBESExQVFhcYGRobHB0eH3vnG8V60uQSnDwjdsUlwT0CiM1ZDUsNfhzbCCNt8RmL")]
    [InlineData(1, "ｃorrect horse", "AQABEBESExQVFhcYGRobHB0eH3vnG8V60uQSnDwjdsUlwT0CiM1ZDUsNfhzbCCNt8RmL")] // full-width 'c'
    [InlineData(1, "coffee", "AQABEBESExQVFhcYGRobHB0eHwm2z0pupQcm4dOB8xxrawnSl1FDCg+CqaFCLK6Sy8bm")]
    [InlineData(1, "coﬀee", "AQABEBESExQVFhcYGRobHB0eHwm2z0pupQcm4dOB8xxrawnSl1FDCg+CqaFCLK6Sy8bm")]     // 'ﬀ' ligature
    // Argon2id (regression vector)
    [InlineData(20, "correct horse", "FAABfPIvSuPGKdac7LzM7630F3bHSRpcIe7GAVnjVIwmIR+JhJQElgmftDIqBF6X5196")]
    public void Hash_VerifiesKnownVector(byte strategyId, string password, string storedHash)
    {
        var service = new HashService(
            Microsoft.Extensions.Options.Options.Create(Options(o => { o.TargetHashStrategyId = strategyId; o.TargetPepperKeyVersion = 1; })),
            new FixedKeyProvider());

        var match = service.VerifyHash(password, storedHash);
        Assert.True(match.IsMatch);
        Assert.False(match.RequiresRotation);
        Assert.False(service.VerifyHash(password + "!", storedHash).IsMatch);
        Assert.False(service.VerifyHash(password.ToUpperInvariant(), storedHash).IsMatch); // case is preserved
    }
    /* */

    // === ENCRYPTION (regression vectors) === /* */
    [Theory]
    [InlineData(1, "order:42", "AQABBOilEGyilxtKpYRRQCVA/TSpuzC6GSkce/0KlP4J+W80Y68yt06PqLhF9b4/1ArfK5NfLUpnKWon+BijY39+jrDzoQqzIUZy")]
    [InlineData(2, "order:42", "AgABfjAxDzcA1gj4CXrVBez8k3xb20qVYsJVeH2Gb0SvgsTNTNp2v+ekO/yoixIPptbW2Z8wx+IERve4hDrvRdHRRyXQ8WPKXcop")]
    [InlineData(3, "order:42", "AwABKzBi73wO8efY8m+scEV+L5sLELD9qGqXLr80VvNkfVxMW5rmKLzTcEVbbQuj5MIETNljyVriVry6sZZ638h915chW5AmMrJ4")]
    [InlineData(20, "order:42", "FAAB92FcBgrNKd849m78E8PPZEAgcrJPH8vmEHpm/FjTqjBxly0/ruyT1xKrVBihJ99aLPsEuqNmyJs5lJcvJlMNhxJp2Zr049Or")]
    public void Encryption_DecryptsKnownVector_WithAssociatedData(byte strategyId, string associatedData, string storedCipher)
    {
        var service = CreateEncryptionService(strategyId);

        var result = service.Decrypt(storedCipher, associatedData);
        Assert.Equal(UnicodeText, result.PlainText);
        Assert.False(result.RequiresRotation);
        Assert.ThrowsAny<Exception>(() => service.Decrypt(storedCipher));
    }

    [Theory]
    [InlineData(1, "AQABPxYpE1Seyh4o+P91Ucu0Ea6fJG7MmxZFK68JSbzwooL+Z8P8hKYbfHGxePH8g26C2g==")]
    [InlineData(2, "AgAB4wzlrUj/gssChGL4/pJ/hSoKy/u7+ZKRWmqhyrYz/Q9uNI05fw/2xkNU7WaAkVoEiQ==")]
    [InlineData(3, "AwAB5Sc3w0yu5nqYv4RlxBeMPjvIp8ODHGD2ZLcSHFTUVHs06t+nctUFR+BzJgeL5k5IIw==")]
    [InlineData(20, "FAABNtiO6jGtcGXRuMXNxtBLq23IjiLPA8XUZ1gjz2lULhQgA2LjI0CVbgWUYSNP8Ct5YQ==")]
    public void Encryption_DecryptsKnownVector_WithoutAssociatedData(byte strategyId, string storedCipher)
        => Assert.Equal("hello", CreateEncryptionService(strategyId).Decrypt(storedCipher).PlainText);

    private static EncryptionService CreateEncryptionService(byte strategyId) => new(
        Microsoft.Extensions.Options.Options.Create(Options(o => { o.TargetEncryptionStrategyId = strategyId; o.TargetEncryptionKeyVersion = 1; })),
        new FixedKeyProvider());
    /* */
}
