using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Services;

namespace OcclusionGlitch.Cryptography.Tests.Hashing;

/// <summary>
/// Service behavior that does not depend on a particular strategy: input handling and interaction with <c>IKeyProvider</c>.
/// Uses PBKDF2 (strategy 1) to keep the tests fast.
/// </summary>
public class HashServiceTests
{
    // === HELPERS === /* */
    private static HashService Service(TestKeyProvider? keys = null)
        => TestServices.Hashing(o => o.TargetHashStrategyId = 1, keys);
    /* */

    // === INPUT === /* */
    [Fact]
    public void Verify_AcceptsLineWrappedBase64()
    {
        var service = Service();
        var hash = service.Hash("password");

        Assert.True(service.Verify("password", hash[..2] + " \r\n" + hash[2..]).IsMatch);
    }

    [Fact]
    public void Verify_PreservesCaseAndWhitespace()
    {
        var service = Service();
        var hash = service.Hash("Password");

        Assert.False(service.Verify("password", hash).IsMatch);
        Assert.False(service.Verify("Password ", hash).IsMatch);
    }
    /* */

    // === KEY PROVIDER === /* */
    [Fact]
    public void PepperProviderException_IsWrappedInGlitchCryptException()
    {
        var keys = new TestKeyProvider(pepperKey: _ => throw new InvalidOperationException("vault down"));

        var ex = Assert.Throws<GlitchCryptException>(() => Service(keys).Hash("password"));
        Assert.IsType<InvalidOperationException>(ex.InnerException);
    }

    [Fact]
    public void ProviderPepper_IsNeverModified_AndServiceKeepsWorkingAcrossCalls()
    {
        // Providers commonly cache keys; wiping a cached pepper would silently break every later hash
        var cachedPepper = TestKeyProvider.PepperKeyFor(1);
        var expected = (byte[])cachedPepper.Clone();
        var service = Service(new TestKeyProvider(pepperKey: _ => cachedPepper));

        var first = service.Hash("password");
        var second = service.Hash("password");

        Assert.Equal(expected, cachedPepper);
        Assert.True(service.Verify("password", first).IsMatch);
        Assert.True(service.Verify("password", second).IsMatch);
        Assert.Equal(expected, cachedPepper);
    }
    /* */
}
