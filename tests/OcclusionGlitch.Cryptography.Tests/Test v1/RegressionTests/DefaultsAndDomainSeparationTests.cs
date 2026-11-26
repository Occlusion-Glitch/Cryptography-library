using Microsoft.Extensions.Options;
using Moq;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services;
using System.Security.Cryptography;
using System.Text;

namespace OcclusionGlitch.Cryptography.Tests.RegressionTests;

public class DefaultsAndDomainSeparationTests
{
    private static readonly byte[] Pepper = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    private static Mock<IKeyProvider> CreateKeyProvider()
    {
        var mock = new Mock<IKeyProvider>();
        // Return a fresh copy each call: services zero the returned buffer after use
        mock.Setup(k => k.GetPepperKey(It.IsAny<ushort>())).Returns(() => (byte[])Pepper.Clone());
        mock.Setup(k => k.GetEncryptionKey(It.IsAny<ushort>())).Returns(() => new byte[32]);
        return mock;
    }

    [Fact]
    public void BlindIndexService_WithDefaultOptions_DoesNotThrow()
    {
        var service = new BlindIndexService(Options.Create(new GlitchCryptOptions()), CreateKeyProvider().Object);

        var target = service.GenerateTargetBlindIndex("user@example.com");
        var search = service.GenerateSearchIndices("user@example.com");

        Assert.False(string.IsNullOrEmpty(target.FullBlindIndex));
        Assert.Equal(target.FullBlindIndex, search.TargetBlindIndex.FullBlindIndex);
    }

    [Fact]
    public void BlindIndex_DoesNotEqual_RawPepperHmac()
    {
        // Strategy 1 = full-length HMAC-SHA256. Before the fix it equalled HMAC(pepper, text),
        // which is exactly the pre-hash HashService feeds into PBKDF2/Argon2.
        var options = new GlitchCryptOptions { TargetBlindIndexStrategyId = 1 };
        var service = new BlindIndexService(Options.Create(options), CreateKeyProvider().Object);
        const string text = "secret-value";

        byte[] indexBytes = Convert.FromBase64String(service.GenerateTargetBlindIndex(text).FullBlindIndex)[3..];
        byte[] rawPepperHmac = HMACSHA256.HashData(Pepper, Encoding.UTF8.GetBytes(text.Normalize(NormalizationForm.FormC)));

        Assert.NotEqual(rawPepperHmac, indexBytes);
    }

    [Fact]
    public void HashService_StillVerifies_WithDerivedPepper()
    {
        var options = new GlitchCryptOptions { TargetHashStrategyId = 1 };
        var service = new HashService(Options.Create(options), CreateKeyProvider().Object);

        var hash = service.GenerateTargetHash("password");

        Assert.True(service.VerifyHash("password", hash.FullHash).IsMatch);
        Assert.False(service.VerifyHash("wrong", hash.FullHash).IsMatch);
    }
}
