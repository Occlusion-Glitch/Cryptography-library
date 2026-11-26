using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Services;
using System.Security.Cryptography;
using System.Text;

namespace OcclusionGlitch.Cryptography.Tests.BlindIndex;

/// <summary>
/// Service behavior that does not depend on a particular strategy: defaults, key separation and interaction with <c>IKeyProvider</c>.
/// </summary>
public class BlindIndexServiceTests
{
    // === HELPERS === /* */
    private static BlindIndexService Service(TestKeyProvider? keys = null, byte strategyId = 2)
        => TestServices.BlindIndex(o => o.TargetBlindIndexStrategyId = strategyId, keys);
    /* */

    // === DEFAULTS === /* */
    [Fact]
    public void DefaultOptions_ProduceWorkingIndex()
    {
        var service = TestServices.BlindIndex();

        var index = service.CreateIndex("user@example.com");

        Assert.False(string.IsNullOrEmpty(index));
        Assert.Equal(index, service.CreateSearchIndices("user@example.com")[0]);
    }
    /* */

    // === KEY SEPARATION === /* */
    [Fact]
    public void Index_IsNotTheRawPepperHmac()
    {
        // Strategy 1 = full-length HMAC-SHA256. Without a purpose-specific sub-key it would equal HMAC(pepper, text),
        // which is exactly the pre-hash HashService feeds into PBKDF2/Argon2.
        const string text = "secret-value";
        var pepper = TestKeyProvider.PepperKeyFor(1);

        byte[] indexHmac = Convert.FromBase64String(Service(strategyId: 1).CreateIndex(text, normalize: false))[PackageAssert.HeaderSize..];
        byte[] rawPepperHmac = HMACSHA256.HashData(pepper, Encoding.UTF8.GetBytes(text));

        Assert.NotEqual(rawPepperHmac, indexHmac);
    }

    [Fact]
    public void DifferentPepperVersions_ProduceDifferentIndices()
    {
        static byte[] Hmac(string index) => Convert.FromBase64String(index)[PackageAssert.HeaderSize..];
        var v1 = TestServices.BlindIndex(o => o.TargetPepperKeyVersion = 1).CreateIndex("value");
        var v2 = TestServices.BlindIndex(o => o.TargetPepperKeyVersion = 2).CreateIndex("value");

        // Compare only the HMAC part: the headers differ anyway because they carry the version
        Assert.NotEqual(Hmac(v1), Hmac(v2));
    }
    /* */

    // === KEY PROVIDER === /* */
    [Fact]
    public void PepperProviderException_IsWrappedInGlitchCryptException()
    {
        var keys = new TestKeyProvider(pepperKey: _ => throw new InvalidOperationException("vault down"));

        var ex = Assert.Throws<GlitchCryptException>(() => Service(keys).CreateIndex("value"));
        Assert.IsType<InvalidOperationException>(ex.InnerException);
    }

    [Fact]
    public void ProviderPepper_IsNeverModified_AndIndexStaysDeterministic()
    {
        // Providers commonly cache keys; wiping a cached pepper would silently change every later index
        var cachedPepper = TestKeyProvider.PepperKeyFor(1);
        var expected = (byte[])cachedPepper.Clone();
        var service = Service(new TestKeyProvider(pepperKey: _ => cachedPepper));

        var first = service.CreateIndex("user@example.com");
        var second = service.CreateIndex("user@example.com");

        Assert.Equal(expected, cachedPepper);
        Assert.Equal(first, second);
    }
    /* */
}
