using Microsoft.Extensions.Options;
using Moq;
using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.EncryptionTests;

public class EncryptionHardeningTests
{
    // === HELPERS === /* */
    private static EncryptionService Encryption(Mock<IKeyProvider> keyProvider, byte strategyId = 2)
        => new(Options.Create(new GlitchCryptOptions { TargetEncryptionStrategyId = strategyId, TargetEncryptionKeyVersion = 1 }), keyProvider.Object);
    private static Mock<IKeyProvider> SameKeyForAllVersions()
    {
        var mock = new Mock<IKeyProvider>();
        mock.Setup(k => k.GetEncryptionKey(It.IsAny<ushort>())).Returns(() => Enumerable.Repeat((byte)0x42, 32).ToArray());
        return mock;
    }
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
        var service = Encryption(SameKeyForAllVersions(), strategyId);
        var package = Convert.FromBase64String(service.Encrypt("data", "ctx"));

        package[2] ^= 0x01; // key version 1 -> 0
        var tampered = Convert.ToBase64String(package);

        Assert.Throws<GlitchCryptException>(() => service.Decrypt(tampered, "ctx"));
    }
    /* */

    // === ASSOCIATED DATA === /* */
    [Fact]
    public void WhitespaceAssociatedData_IsAuthenticated_NotIgnored()
    {
        var service = Encryption(SameKeyForAllVersions());
        var cipher = service.Encrypt("data", "   ");

        Assert.Throws<GlitchCryptException>(() => service.Decrypt(cipher));
        Assert.Throws<GlitchCryptException>(() => service.Decrypt(cipher, " "));
        Assert.Equal("data", service.Decrypt(cipher, "   ").PlainText);
    }

    [Fact]
    public void NullAndEmptyAssociatedData_AreEquivalent()
    {
        var service = Encryption(SameKeyForAllVersions());

        Assert.Equal("data", service.Decrypt(service.Encrypt("data", "")).PlainText);
        Assert.Equal("data", service.Decrypt(service.Encrypt("data"), "").PlainText);
    }
    /* */

    // === WRAPPED INPUT === /* */
    [Fact]
    public void WrappedBase64Input_IsAccepted()
    {
        // Base64 decoding ignores whitespace, so a line-wrapped package (e.g. from a config file or e-mail) is still valid
        static string Wrap(string base64) => base64[..2] + " \r\n" + base64[2..];
        var keyProvider = SameKeyForAllVersions();
        keyProvider.Setup(k => k.GetPepperKey(It.IsAny<ushort>())).Returns(() => Enumerable.Repeat((byte)0x24, 32).ToArray());
        var options = Options.Create(new GlitchCryptOptions { TargetHashStrategyId = 1 });

        var encryption = new EncryptionService(options, keyProvider.Object);
        var encrypted = encryption.Encrypt("data");
        Assert.Equal("data", encryption.Decrypt(Wrap(encrypted)).PlainText);

        var hash = new HashService(options, keyProvider.Object);
        var hashed = hash.Hash("password");
        Assert.True(hash.Verify("password", Wrap(hashed)).IsMatch);
    }
    /* */

    // === RESULTS === /* */
    [Fact]
    public void DecryptResult_SupportsDeconstruction()
    {
        var service = Encryption(SameKeyForAllVersions());

        var (plainText, requiresRotation) = service.Decrypt(service.Encrypt("secret"));

        Assert.Equal("secret", plainText);
        Assert.False(requiresRotation);
    }

    [Fact]
    public void DecryptResult_ToString_DoesNotLeakPlainText()
    {
        var service = Encryption(SameKeyForAllVersions());

        var text = service.Decrypt(service.Encrypt("top-secret-value")).ToString();

        Assert.DoesNotContain("top-secret-value", text);
        Assert.Contains("RequiresRotation = False", text);
    }
    /* */

    // === KEY PROVIDER ERRORS === /* */
    [Fact]
    public void KeyProviderException_IsWrappedInGlitchCryptException()
    {
        var mock = new Mock<IKeyProvider>();
        mock.Setup(k => k.GetEncryptionKey(It.IsAny<ushort>())).Throws(new KeyNotFoundException("no such key"));

        var ex = Assert.Throws<GlitchCryptException>(() => Encryption(mock).Encrypt("data"));
        Assert.IsType<KeyNotFoundException>(ex.InnerException);
    }

    [Fact]
    public void Decrypt_Fails_WhenKeyProviderReturnsEmptyKey()
    {
        var cipher = Encryption(SameKeyForAllVersions()).Encrypt("data");
        var empty = new Mock<IKeyProvider>();
        empty.Setup(k => k.GetEncryptionKey(It.IsAny<ushort>())).Returns(Array.Empty<byte>());

        Assert.Throws<GlitchCryptException>(() => Encryption(empty).Decrypt(cipher));
    }

    [Fact]
    public void PepperProviderException_IsWrappedInGlitchCryptException()
    {
        var mock = new Mock<IKeyProvider>();
        mock.Setup(k => k.GetPepperKey(It.IsAny<ushort>())).Throws(new InvalidOperationException("vault down"));
        var options = Options.Create(new GlitchCryptOptions());

        var hashEx = Assert.Throws<GlitchCryptException>(() => new HashService(options, mock.Object).Hash("p"));
        var indexEx = Assert.Throws<GlitchCryptException>(() => new BlindIndexService(options, mock.Object).CreateIndex("v"));
        Assert.IsType<InvalidOperationException>(hashEx.InnerException);
        Assert.IsType<InvalidOperationException>(indexEx.InnerException);
    }
    /* */
}
