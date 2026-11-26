using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Tests.BlindIndexTests.BaseTest;
using System.Text;

namespace OcclusionGlitch.Cryptography.Tests.BlindIndexTests.Sha256;

public class BlindIndexVersion2Sha256Test : BlindIndexServiceTestBase
{
    // === CONSTRUCTORS === /* */
    public BlindIndexVersion2Sha256Test() : base(2)
    {
        SetupPepperKey(100, Encoding.UTF8.GetBytes("super-secret-pepper-100"));
    }
    /* */

    // === TEST METHODS === /* */
    [Fact]
    public void CreateIndex_ShouldReturnCorrectFormatForStrategy2()
    {
        // Arrange
        var service = CreateService();
        var plainText = "hello-world";

        // Act
        var result = service.CreateIndex(plainText);

        // Assert
        Assert.False(service.RequiresRotation(result));

        // Перевірка заголовка: ID стратегії 2, цільова версія pepper
        AssertBlindIndexHeader(result, _options.TargetBlindIndexStrategyId, _options.TargetPepperKeyVersion);

        // Перевірка довжини для Стратегії 2:
        // 3 байти (header) + 16 байт (hash) = 19 байт.
        // Base64 для 19 байт завжди має довжину 28 символів (включаючи padding '==')
        Assert.Equal(28, result.Length);
    }

    [Fact]
    public void CreateSearchIndices_WithLegacyKeys_ShouldHandleTruncatedHash()
    {
        // Arrange
        SetupPepperKey(_options.TargetPepperKeyVersion, Encoding.UTF8.GetBytes("pepper-1"));
        SetupPepperKey(99, Encoding.UTF8.GetBytes("pepper-99"));
        SetupPepperKey(98, Encoding.UTF8.GetBytes("pepper-98"));

        var service = CreateService();

        // Act
        var result = service.CreateSearchIndices("some-data");

        // Assert
        Assert.Equal(3, result.Count);

        // Перевіряємо, що всі індекси мають довжину, відповідну 2-й стратегії (28 символів Base64)
        foreach (var index in result)
            Assert.Equal(28, index.Length);

        // Пошук та валідація конкретних версій
        var targetIndex = FindIndexByVersion(result, _options.TargetPepperKeyVersion);
        var legacyIndex99 = FindIndexByVersion(result, 99);

        Assert.Equal(targetIndex, result[0]); // цільовий індекс завжди перший
        Assert.False(service.RequiresRotation(targetIndex));
        Assert.True(service.RequiresRotation(legacyIndex99));

        // Перевірка, що навіть у legacy індексу правильний ID стратегії (2)
        AssertBlindIndexHeader(legacyIndex99, _options.TargetBlindIndexStrategyId, 99);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void CreateIndex_ShouldThrowIfPlainTextInvalid(string? invalidText)
    {
        var service = CreateService();
        Assert.Throws<GlitchCryptException>(() => service.CreateIndex(invalidText!));
    }
    /* */

    // === HELPERS === /* */
    /// <summary>Finds the index whose header contains the expected pepper key version.</summary>
    private string FindIndexByVersion(IEnumerable<string> indices, ushort expectedVersion)
        => indices.FirstOrDefault(index =>
           {
               var bytes = Convert.FromBase64String(index);
               return bytes.Length >= 3 && (ushort)((bytes[1] << 8) | bytes[2]) == expectedVersion;
           })
           ?? throw new Exception($"Index with version {expectedVersion} not found. Strategy: {_options.TargetBlindIndexStrategyId}");
    /* */
}
