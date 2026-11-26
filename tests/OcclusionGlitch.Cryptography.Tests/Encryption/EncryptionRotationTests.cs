using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.Encryption;

/// <summary>
/// Rotation: packages created with an outdated strategy or key version stay decryptable and are flagged for re-encryption.
/// </summary>
public class EncryptionRotationTests
{
    // === HELPERS === /* */
    private static EncryptionService Service(byte strategyId, ushort keyVersion)
        => TestServices.Encryption(o => { o.TargetEncryptionStrategyId = strategyId; o.TargetEncryptionKeyVersion = keyVersion; });
    /* */

    // === TESTS === /* */
    [Fact]
    public void RequiresRotation_DetectsStrategyAndKeyChanges()
    {
        var cipher = Service(2, 1).Encrypt("data");

        Assert.False(Service(2, 1).RequiresRotation(cipher));
        Assert.True(Service(20, 1).RequiresRotation(cipher));
        Assert.True(Service(2, 2).RequiresRotation(cipher));
    }

    [Fact]
    public void Decrypt_LegacyPackage_ReturnsPlainTextAndFlagsRotation()
    {
        var legacyCipher = Service(2, 1).Encrypt("data");
        var upgraded = Service(20, 2);

        var (plainText, requiresRotation) = upgraded.Decrypt(legacyCipher);

        Assert.Equal("data", plainText);
        Assert.True(requiresRotation);
        Assert.False(upgraded.RequiresRotation(upgraded.Encrypt(plainText)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("NotBase64!")]
    [InlineData("AgABAAAA")] // valid header (strategy 2), missing salt/nonce/tag
    [InlineData("/wABAAAA")] // unknown strategy 255
    public void RequiresRotation_ThrowsOnInvalidPackage(string invalid)
        => Assert.Throws<GlitchCryptException>(() => Service(2, 1).RequiresRotation(invalid));
    /* */
}
