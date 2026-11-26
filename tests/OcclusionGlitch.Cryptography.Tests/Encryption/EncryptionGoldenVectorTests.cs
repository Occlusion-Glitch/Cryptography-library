using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.Encryption;

/// <summary>
/// Known-answer tests that pin the stored cipher format. If they fail, data encrypted by an earlier build can no longer be
/// decrypted — do NOT update the expected values unless the format change is intentional (and then add a new strategy ID).
/// </summary>
/// <remarks>
/// Keys: <see cref="TestKeyProvider.Golden"/> (encryption key = 0x00..0x1F). These are regression vectors produced by this library;
/// the random salt and nonce are embedded in each package.
/// </remarks>
public class EncryptionGoldenVectorTests
{
    // === HELPERS === /* */
    private const string UnicodeText = "\u041F\u0440\u0438\u0432\u0456\u0442, \u0441\u0432\u0456\u0442! \U0001F510"; // Привіт, світ! + lock emoji

    private static EncryptionService Service(byte strategyId)
        => TestServices.Encryption(o => { o.TargetEncryptionStrategyId = strategyId; o.TargetEncryptionKeyVersion = 1; }, TestKeyProvider.Golden());
    /* */

    // === TESTS === /* */
    [Theory]
    [InlineData(1, "order:42", "AQABBOilEGyilxtKpYRRQCVA/TSpuzC6GSkce/0KlP4J+W80Y68yt06PqLhF9b4/1ArfK5NfLUpnKWon+BijY39+jrDzoQqzIUZy")]
    [InlineData(2, "order:42", "AgABfjAxDzcA1gj4CXrVBez8k3xb20qVYsJVeH2Gb0SvgsTNTNp2v+ekO/yoixIPptbW2Z8wx+IERve4hDrvRdHRRyXQ8WPKXcop")]
    [InlineData(3, "order:42", "AwABKzBi73wO8efY8m+scEV+L5sLELD9qGqXLr80VvNkfVxMW5rmKLzTcEVbbQuj5MIETNljyVriVry6sZZ638h915chW5AmMrJ4")]
    [InlineData(20, "order:42", "FAAB92FcBgrNKd849m78E8PPZEAgcrJPH8vmEHpm/FjTqjBxly0/ruyT1xKrVBihJ99aLPsEuqNmyJs5lJcvJlMNhxJp2Zr049Or")]
    public void Decrypt_MatchesKnownVector_WithAssociatedData(byte strategyId, string associatedData, string storedCipher)
    {
        var service = Service(strategyId);

        var (plainText, requiresRotation) = service.Decrypt(storedCipher, associatedData);
        Assert.Equal(UnicodeText, plainText);
        Assert.False(requiresRotation);
        Assert.Throws<GlitchCryptException>(() => service.Decrypt(storedCipher)); // associated data is required
    }

    [Theory]
    [InlineData(1, "AQABPxYpE1Seyh4o+P91Ucu0Ea6fJG7MmxZFK68JSbzwooL+Z8P8hKYbfHGxePH8g26C2g==")]
    [InlineData(2, "AgAB4wzlrUj/gssChGL4/pJ/hSoKy/u7+ZKRWmqhyrYz/Q9uNI05fw/2xkNU7WaAkVoEiQ==")]
    [InlineData(3, "AwAB5Sc3w0yu5nqYv4RlxBeMPjvIp8ODHGD2ZLcSHFTUVHs06t+nctUFR+BzJgeL5k5IIw==")]
    [InlineData(20, "FAABNtiO6jGtcGXRuMXNxtBLq23IjiLPA8XUZ1gjz2lULhQgA2LjI0CVbgWUYSNP8Ct5YQ==")]
    public void Decrypt_MatchesKnownVector_WithoutAssociatedData(byte strategyId, string storedCipher)
        => Assert.Equal("hello", Service(strategyId).Decrypt(storedCipher).PlainText);
    /* */
}
