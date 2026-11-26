using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Kernel;
using OcclusionGlitch.Cryptography.Services.Validation;

namespace OcclusionGlitch.Cryptography.Tests.KernelTests;

public class GlitchCryptExtensionsTests
{
    // === HELPERS === /* */
    private sealed class TestKeyProvider : IKeyProvider
    {
        public byte[] GetEncryptionKey(ushort keyVersion) => Enumerable.Repeat((byte)keyVersion, 32).ToArray();
        public byte[] GetPepperKey(ushort keyVersion) => Enumerable.Repeat((byte)(keyVersion + 100), 32).ToArray();
    }
    private sealed class OtherKeyProvider : IKeyProvider
    {
        public byte[] GetEncryptionKey(ushort keyVersion) => new byte[32];
        public byte[] GetPepperKey(ushort keyVersion) => new byte[32];
    }
    private static IConfigurationSection Section(Dictionary<string, string?> values)
        => new ConfigurationBuilder().AddInMemoryCollection(values).Build().GetSection("GlitchCrypt");
    /* */

    // === CONFIGURATION BINDING === /* */
    [Fact]
    public void AddGlitchCryptography_BindsOptionsFromConfigurationSection()
    {
        var section = Section(new()
        {
            ["GlitchCrypt:TargetEncryptionStrategyId"] = "2",
            ["GlitchCrypt:TargetEncryptionKeyVersion"] = "7",
            ["GlitchCrypt:TargetBlindIndexStrategyId"] = "1",
            ["GlitchCrypt:TargetPepperKeyVersion"] = "4",
            ["GlitchCrypt:LegacyBlindIndexVersions:0:StrategyId"] = "2",
            ["GlitchCrypt:LegacyBlindIndexVersions:0:PepperKeyVersion"] = "3",
        });

        var provider = new ServiceCollection()
            .AddGlitchCryptography(section).AddKeyProvider<TestKeyProvider>()
            .Services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<GlitchCryptOptions>>().Value;

        Assert.Equal(2, options.TargetEncryptionStrategyId);
        Assert.Equal(7, options.TargetEncryptionKeyVersion);
        Assert.Equal(1, options.TargetBlindIndexStrategyId);
        Assert.Equal(4, options.TargetPepperKeyVersion);
        var legacy = Assert.Single(options.LegacyBlindIndexVersions);
        Assert.Equal(2, legacy.StrategyId);
        Assert.Equal(3, legacy.PepperKeyVersion);
    }

    [Fact]
    public void AddGlitchCryptography_ResolvesWorkingServices()
    {
        var provider = new ServiceCollection()
            .AddGlitchCryptography(o => o.TargetHashStrategyId = 1).AddKeyProvider<TestKeyProvider>()
            .Services.BuildServiceProvider();

        var encryption = provider.GetRequiredService<IEncryptionService>();
        var hash = provider.GetRequiredService<IHashService>();
        var blindIndex = provider.GetRequiredService<IBlindIndexService>();

        Assert.Equal("secret", encryption.Decrypt(encryption.EncryptTarget("secret").FullCipher).PlainText);
        Assert.True(hash.VerifyHash("password", hash.GenerateTargetHash("password").FullHash).IsMatch);
        Assert.False(blindIndex.RequiresRotation(blindIndex.GenerateTargetBlindIndex("value").FullBlindIndex));
    }

    [Fact]
    public void AddKeyProvider_CalledTwice_ReplacesPreviousProvider()
    {
        var services = new ServiceCollection();
        services.AddGlitchCryptography().AddKeyProvider<TestKeyProvider>().AddKeyProvider(new OtherKeyProvider());

        Assert.Single(services, d => d.ServiceType == typeof(IKeyProvider));
        Assert.IsType<OtherKeyProvider>(services.BuildServiceProvider().GetRequiredService<IKeyProvider>());
    }
    /* */

    // === VALIDATION === /* */
    [Fact]
    public void ValidateOnStart_ReportsAllInvalidSettings()
    {
        var section = Section(new()
        {
            ["GlitchCrypt:TargetEncryptionStrategyId"] = "99",
            ["GlitchCrypt:TargetPepperKeyVersion"] = "0",
            ["GlitchCrypt:LegacyBlindIndexVersions:0:StrategyId"] = "77",
            ["GlitchCrypt:LegacyBlindIndexVersions:0:PepperKeyVersion"] = "1",
        });
        var provider = new ServiceCollection()
            .AddGlitchCryptography(section).AddKeyProvider<TestKeyProvider>()
            .Services.BuildServiceProvider();

        // IStartupValidator is what the generic host runs on startup for ValidateOnStart
        var ex = Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IStartupValidator>().Validate());

        Assert.Contains(ex.Failures, f => f.Contains(nameof(GlitchCryptOptions.TargetEncryptionStrategyId)));
        Assert.Contains(ex.Failures, f => f.Contains(nameof(GlitchCryptOptions.TargetPepperKeyVersion)));
        Assert.Contains(ex.Failures, f => f.Contains("LegacyBlindIndexVersions[0]"));
    }

    [Fact]
    public void InvalidOptions_WithoutHost_FailWhenServiceIsResolved()
    {
        var provider = new ServiceCollection()
            .AddGlitchCryptography(o => o.TargetBlindIndexStrategyId = 20).AddKeyProvider<TestKeyProvider>()
            .Services.BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IBlindIndexService>());
    }

    [Fact]
    public void ValidateOnStart_FailsWithClearMessage_WhenKeyProviderIsNotRegistered()
    {
        var provider = new ServiceCollection().AddGlitchCryptography().Services.BuildServiceProvider();

        var ex = Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IStartupValidator>().Validate());

        Assert.Contains(ex.Failures, f => f.Contains(nameof(IKeyProvider)) && f.Contains("AddKeyProvider"));
    }

    [Fact]
    public void ValidateOnStart_Succeeds_WhenKeyProviderIsRegistered()
    {
        var provider = new ServiceCollection().AddGlitchCryptography().AddKeyProvider<TestKeyProvider>().Services.BuildServiceProvider();

        provider.GetRequiredService<IStartupValidator>().Validate();
    }

    [Fact]
    public void Validator_AcceptsDefaultOptions()
        => Assert.True(new GlitchCryptOptionsValidator().Validate(null, new GlitchCryptOptions()).Succeeded);
    /* */
}
