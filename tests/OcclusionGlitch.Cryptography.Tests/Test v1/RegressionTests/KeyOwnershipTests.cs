using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.RegressionTests;

/// <summary>
/// The library must never modify arrays returned by <see cref="IKeyProvider"/>: providers commonly cache keys,
/// and wiping a cached key silently turns every following operation into an all-zero-key operation.
/// </summary>
public class KeyOwnershipTests
{
    // === HELPERS === /* */
    private sealed class CachingKeyProvider : IKeyProvider
    {
        public readonly byte[] EncryptionKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        public readonly byte[] PepperKey = Enumerable.Range(101, 32).Select(i => (byte)i).ToArray();
        public byte[] GetEncryptionKey(ushort keyVersion) => EncryptionKey;   // cached array, no copy
        public byte[] GetPepperKey(ushort keyVersion) => PepperKey; // cached array, no copy
    }
    private static readonly byte[] ExpectedEncryptionKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    private static readonly byte[] ExpectedPepperKey = Enumerable.Range(101, 32).Select(i => (byte)i).ToArray();
    /* */

    // === TESTS === /* */
    [Fact]
    public void EncryptionService_DoesNotModifyProviderKey_AndKeepsWorkingAcrossCalls()
    {
        var provider = new CachingKeyProvider();
        var service = new EncryptionService(Options.Create(new GlitchCryptOptions()), provider);

        var first = service.EncryptTarget("first").FullCipher;
        var second = service.EncryptTarget("second").FullCipher;

        Assert.Equal(ExpectedEncryptionKey, provider.EncryptionKey);
        Assert.Equal("first", service.Decrypt(first).PlainText);
        Assert.Equal("second", service.Decrypt(second).PlainText);
        Assert.Equal(ExpectedEncryptionKey, provider.EncryptionKey);
    }

    [Fact]
    public void HashService_DoesNotModifyProviderPepper_AndKeepsWorkingAcrossCalls()
    {
        var provider = new CachingKeyProvider();
        var service = new HashService(Options.Create(new GlitchCryptOptions { TargetHashStrategyId = 1 }), provider);

        var first = service.GenerateTargetHash("password").FullHash;
        var second = service.GenerateTargetHash("password").FullHash;

        Assert.Equal(ExpectedPepperKey, provider.PepperKey);
        Assert.True(service.VerifyHash("password", first).IsMatch);
        Assert.True(service.VerifyHash("password", second).IsMatch);
        Assert.Equal(ExpectedPepperKey, provider.PepperKey);
    }

    [Fact]
    public void BlindIndexService_DoesNotModifyProviderPepper_AndStaysDeterministic()
    {
        var provider = new CachingKeyProvider();
        var service = new BlindIndexService(Options.Create(new GlitchCryptOptions()), provider);

        var first = service.GenerateTargetBlindIndex("user@example.com").FullBlindIndex;
        var second = service.GenerateTargetBlindIndex("user@example.com").FullBlindIndex;

        Assert.Equal(ExpectedPepperKey, provider.PepperKey);
        Assert.Equal(first, second);
    }
    /* */
}
