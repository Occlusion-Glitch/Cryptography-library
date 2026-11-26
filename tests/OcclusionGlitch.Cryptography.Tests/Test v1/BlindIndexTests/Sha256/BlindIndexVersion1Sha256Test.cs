using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Tests.BlindIndexTests.BaseTest;
using System.Text;

namespace OcclusionGlitch.Cryptography.Tests.BlindIndexTests.Sha256;

public class BlindIndexVersion1Sha256Test: BlindIndexServiceTestBase
{
    // === CONSTRUCTORS === /* */
    public BlindIndexVersion1Sha256Test() : base(1)
    {
        SetupPepperKey(100, Encoding.UTF8.GetBytes("super-secret-pepper-100"));
    }
    /* */

    // === TEST METHODS === /* */
    [Fact]
    public void CreateIndex_ShouldReturnCorrectFormat()
    {
        // Arrange
        var service = CreateService();
        var plainText = "hello-world";

        // Act
        var result = service.CreateIndex(plainText);

        // Assert
        Assert.False(service.RequiresRotation(result));
        AssertBlindIndexHeader(result, _options.TargetBlindIndexStrategyId, 1);

        // Стратегія 1: 3 байти (header) + 32 байти (hash) = 35 байт -> 48 символів Base64
        Assert.Equal(48, result.Length);
    }

    [Fact]
    public void CreateSearchIndices_WithLegacyKeys_ShouldReturnMultipleIndices()
    {
        // Arrange
        _options.TargetPepperKeyVersion = 100;

        SetupPepperKey(100, Encoding.UTF8.GetBytes("pepper-100"));
        SetupPepperKey(99, Encoding.UTF8.GetBytes("pepper-99"));
        SetupPepperKey(98, Encoding.UTF8.GetBytes("pepper-98"));

        var service = CreateService();

        // Act
        var result = service.CreateSearchIndices("some-data");

        // Assert
        Assert.Equal(3, result.Count);

        // Шукаємо конкретні версії, розкодовуючи заголовок
        var targetIndex = FindIndexByVersion(result, 100);
        var legacyIndex99 = FindIndexByVersion(result, 99);
        var legacyIndex98 = FindIndexByVersion(result, 98);

        Assert.Equal(targetIndex, result[0]); // цільовий індекс завжди перший
        Assert.False(service.RequiresRotation(targetIndex));
        Assert.True(service.RequiresRotation(legacyIndex99));
        Assert.True(service.RequiresRotation(legacyIndex98));

        // Додатково перевіряємо заголовок через базовий метод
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
    private static string FindIndexByVersion(IEnumerable<string> indices, ushort expectedVersion)
        => indices.FirstOrDefault(index =>
           {
               var bytes = Convert.FromBase64String(index);
               return bytes.Length >= 3 && (ushort)((bytes[1] << 8) | bytes[2]) == expectedVersion;
           })
           ?? throw new Exception($"Index with version {expectedVersion} not found in the result.");
    /* */
}
