using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Services;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using OcclusionGlitch.Cryptography.Services.Internal.Snapshots;

namespace OcclusionGlitch.Cryptography.Tests.Hashing;

/// <summary>
/// Contract tests that every hashing strategy must pass. Each strategy gets a subclass in <c>Strategies/</c>.
/// Package layout: [strategyId (1 byte)] [pepper key version (2 bytes)] [salt] [hash], Base64-encoded.
/// </summary>
public abstract class HashTestBase
{
    // === PROPERTIES === /* */
    protected const ushort _keyVersion = 1;
    protected readonly byte _strategyId;
    internal readonly HashStrategySnapshot _strategy;
    protected readonly HashService _service;

    public static IEnumerable<object[]> StandardTestStrings => new List<object[]>
    {
        new object[] { "SecurePassword123!" },
        new object[] { "User_Email_Example@domain.com" },
        new object[] { "Іванов Іван Іванович" }, // UTF-8 check
        new object[] { "1234-5678-9012-3456" }, // Sensitive ID check
        new object[] { "Short" }
    };
    /* */

    // === CONSTRUCTORS === /* */
    protected HashTestBase(byte strategyId)
    {
        _strategyId = strategyId;
        _strategy = HashStrategyProvider.GetStrategy(strategyId);
        _service = Service(_keyVersion);
    }
    /* */

    // === HELPERS === /* */
    private protected HashService Service(ushort pepperKeyVersion, TestKeyProvider? keys = null)
        => TestServices.Hashing(o => { o.TargetHashStrategyId = _strategyId; o.TargetPepperKeyVersion = pepperKeyVersion; }, keys);
    /* */

    // === TESTS (FORMAT) === /* */
    [Fact]
    public void Hash_ProducesExpectedPackage()
    {
        var result = _service.Hash("SecretPassword");

        PackageAssert.HasHeader(result, _strategyId, _keyVersion);
        PackageAssert.HasByteLength(result, PackageAssert.HeaderSize + _strategy.SaltSize + _strategy.HashSize);
    }

    [Theory]
    [MemberData(nameof(StandardTestStrings))]
    public void Hash_IsSalted_SameInputProducesDifferentHashes(string input)
    {
        var result1 = _service.Hash(input);
        var result2 = _service.Hash(input);

        // Random salt makes every hash unique, while the header (strategy and key version) stays the same
        Assert.NotEqual(result1, result2);
        Assert.Equal(PackageAssert.ReadHeader(result1), PackageAssert.ReadHeader(result2));
    }
    /* */

    // === TESTS (VERIFY) === /* */
    [Theory]
    [MemberData(nameof(StandardTestStrings))]
    public void Verify_ReturnsMatch_ForCorrectInput(string input)
    {
        var (isMatch, requiresRotation) = _service.Verify(input, _service.Hash(input));

        Assert.True(isMatch);
        Assert.False(requiresRotation);
    }

    [Theory]
    [MemberData(nameof(StandardTestStrings))]
    public void Verify_ReturnsNoMatch_ForIncorrectInput(string input)
        => Assert.False(_service.Verify("Incorrect_Password_Value", _service.Hash(input)).IsMatch);

    [Fact]
    public void Verify_ReturnsNoMatch_WhenHashIsTampered()
    {
        var tampered = PackageAssert.FlipBit(_service.Hash("SensitiveData"), index: -1); // last byte of the hash

        Assert.False(_service.Verify("SensitiveData", tampered).IsMatch);
    }

    [Fact]
    public void Verify_FlagsRotation_WhenPepperKeyVersionChanges()
    {
        var oldHash = _service.Hash("Password123");

        var (isMatch, requiresRotation) = Service(pepperKeyVersion: 2).Verify("Password123", oldHash);

        // Same algorithm, but the secret (pepper) was rotated, so the stored hash should be replaced
        Assert.True(isMatch);
        Assert.True(requiresRotation);
    }
    /* */

    // === TESTS (INVALID INPUT) === /* */
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Hash_Throws_WhenInputIsInvalid(string? invalidInput)
        => Assert.Throws<GlitchCryptException>(() => _service.Hash(invalidInput!));

    [Fact]
    public void Verify_Throws_WhenPackageIsMalformed()
    {
        Assert.Throws<GlitchCryptException>(() => _service.Verify("test", "NotBase64!!!"));
        Assert.Throws<GlitchCryptException>(() => _service.Verify("test", Convert.ToBase64String([1, 0]))); // shorter than the header
    }

    [Fact]
    public void Hash_Throws_WhenKeyProviderReturnsEmptyKey()
        => Assert.Throws<GlitchCryptException>(() => Service(_keyVersion, new TestKeyProvider(pepperKey: _ => [])).Hash("Valid text"));
    /* */
}
