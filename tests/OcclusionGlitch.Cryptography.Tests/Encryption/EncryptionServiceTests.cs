using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.Encryption;

/// <summary>
/// Service behavior that does not depend on a particular strategy: header binding, associated data, input handling,
/// results and interaction with <c>IKeyProvider</c>.
/// </summary>
public class EncryptionServiceTests
{
    // === HELPERS === /* */
    private static EncryptionService Service(TestKeyProvider? keys = null, byte strategyId = 2)
        => TestServices.Encryption(o => { o.TargetEncryptionStrategyId = strategyId; o.TargetEncryptionKeyVersion = 1; }, keys ?? TestKeyProvider.SameKeyForAllVersions());
    /* */

    // === HEADER BINDING === /* */
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(20)]
    public void Decrypt_Fails_WhenKeyVersionInHeaderIsTampered(byte strategyId)
    {
        // Provider returns identical key material for every version, so only the header binding can detect the change
        var service = Service(strategyId: strategyId);
        var tampered = PackageAssert.FlipBit(service.Encrypt("data", "ctx"), index: 2); // key version 1 -> 0

        Assert.Throws<GlitchCryptException>(() => service.Decrypt(tampered, "ctx"));
    }
    /* */

    // === ASSOCIATED DATA === /* */
    [Fact]
    public void WhitespaceAssociatedData_IsAuthenticated_NotIgnored()
    {
        var service = Service();
        var cipher = service.Encrypt("data", "   ");

        Assert.Throws<GlitchCryptException>(() => service.Decrypt(cipher));
        Assert.Throws<GlitchCryptException>(() => service.Decrypt(cipher, " "));
        Assert.Equal("data", service.Decrypt(cipher, "   ").PlainText);
    }

    [Fact]
    public void NullAndEmptyAssociatedData_AreEquivalent()
    {
        var service = Service();

        Assert.Equal("data", service.Decrypt(service.Encrypt("data", "")).PlainText);
        Assert.Equal("data", service.Decrypt(service.Encrypt("data"), "").PlainText);
    }
    /* */

    // === INPUT === /* */
    [Fact]
    public void Decrypt_AcceptsLineWrappedBase64()
    {
        // Base64 decoding ignores whitespace, so a line-wrapped package (e.g. from a config file or e-mail) is still valid
        var service = Service();
        var cipher = service.Encrypt("data");

        Assert.Equal("data", service.Decrypt(cipher[..2] + " \r\n" + cipher[2..]).PlainText);
    }
    /* */

    // === RESULTS === /* */
    [Fact]
    public void DecryptResult_SupportsDeconstruction()
    {
        var service = Service();

        var (plainText, requiresRotation) = service.Decrypt(service.Encrypt("secret"));

        Assert.Equal("secret", plainText);
        Assert.False(requiresRotation);
    }

    [Fact]
    public void DecryptResult_ToString_DoesNotLeakPlainText()
    {
        var service = Service();

        var text = service.Decrypt(service.Encrypt("top-secret-value")).ToString();

        Assert.DoesNotContain("top-secret-value", text);
        Assert.Contains("RequiresRotation = False", text);
    }
    /* */

    // === TRY DECRYPT === /* */
    [Fact]
    public void TryDecrypt_ReturnsTrue_ForValidPackage()
    {
        var service = Service();

        Assert.True(service.TryDecrypt(service.Encrypt("data", "ctx"), out var result, "ctx"));
        Assert.Equal("data", result.PlainText);
        Assert.False(result.RequiresRotation);
    }

    [Fact]
    public void TryDecrypt_ReturnsFalse_WhenAssociatedDataDoesNotMatch()
    {
        var service = Service();

        Assert.False(service.TryDecrypt(service.Encrypt("data", "ctx"), out var result, "other"));
        Assert.Equal(default, result);
    }

    [Fact]
    public void TryDecrypt_ReturnsFalse_WhenPackageIsTampered()
    {
        var service = Service();
        var tampered = PackageAssert.FlipBit(service.Encrypt("data"), index: -1);

        Assert.False(service.TryDecrypt(tampered, out _));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("NotBase64!")]
    [InlineData("AgABAAAA")] // valid header (strategy 2), missing salt/nonce/tag
    [InlineData("/wABAAAA")] // unknown strategy 255
    public void TryDecrypt_ReturnsFalse_WhenPackageIsMalformed(string? cipherText)
        => Assert.False(Service().TryDecrypt(cipherText!, out _));

    [Fact]
    public void TryDecrypt_StillThrows_OnKeyProviderFailure()
    {
        var cipher = Service().Encrypt("data");
        var broken = Service(new TestKeyProvider(encryptionKey: _ => throw new KeyNotFoundException("no such key")));

        Assert.Throws<GlitchCryptException>(() => broken.TryDecrypt(cipher, out _));
    }
    /* */

    // === KEY PROVIDER === /* */
    [Fact]
    public void KeyProviderException_IsWrappedInGlitchCryptException()
    {
        var keys = new TestKeyProvider(encryptionKey: _ => throw new KeyNotFoundException("no such key"));

        var ex = Assert.Throws<GlitchCryptException>(() => Service(keys).Encrypt("data"));
        Assert.IsType<KeyNotFoundException>(ex.InnerException);
    }

    [Fact]
    public void Decrypt_Fails_WhenKeyProviderReturnsEmptyKey()
    {
        var cipher = Service().Encrypt("data");
        var empty = new TestKeyProvider(encryptionKey: _ => []);

        Assert.Throws<GlitchCryptException>(() => Service(empty).Decrypt(cipher));
    }

    [Fact]
    public void ProviderKey_IsNeverModified_AndServiceKeepsWorkingAcrossCalls()
    {
        // Providers commonly cache keys; wiping a cached key would silently turn every later call into an all-zero-key call
        var cachedKey = TestKeyProvider.EncryptionKeyFor(1);
        var expected = (byte[])cachedKey.Clone();
        var service = Service(new TestKeyProvider(encryptionKey: _ => cachedKey));

        var first = service.Encrypt("first");
        var second = service.Encrypt("second");

        Assert.Equal(expected, cachedKey);
        Assert.Equal("first", service.Decrypt(first).PlainText);
        Assert.Equal("second", service.Decrypt(second).PlainText);
        Assert.Equal(expected, cachedKey);
    }
    /* */
}
