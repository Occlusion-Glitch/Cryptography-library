using Microsoft.Extensions.Options;
using Moq;
using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Contracts.Options;
using OcclusionGlitch.Cryptography.Services;
using OcclusionGlitch.Cryptography.Services.Internal.Providers;
using OcclusionGlitch.Cryptography.Services.Internal.Snapshots;

namespace OcclusionGlitch.Cryptography.Tests.Base;

public abstract class EncryptionTestBase
{
    /* Base class for all cryptographic tests.
     * Pacakge structure: [strategyId (1 byte)] [key version (2 bytes)] [salt] [nonce] [tag] [cipher text]
     * Ciptext is Base64-encoded and includes the header (strategy ID and key version) for validation during decryption.
     * Max of cipher text length is not strictly defined, but it should be at least long enough to contain the header, salt, nonce, and tag for the given strategy.
     */
    // === PROPERTIES === /* */
    // === PROPERTIES (CONSTANTS) ===
    protected const int _base64HeaderOffset = 4; // Base64 encoding expands data
    protected const int _bytesHeaderOffset = 3; // Number of bytes used for strategy ID and key version in the package header
    // === PROPERTIES (GENERAL) ===
    protected readonly byte _defaultStrategyId; // Default strategy ID for tests
    internal readonly EncryptionStrategySnapshot _encryptionStrategySnapshot;
    protected readonly ushort _defaultKeyVersionDefault; // Default key version for tests
    protected readonly GlitchCryptOptions _options;
    protected readonly EncryptionService _defaultEncryptionService;
    // === PROPERTIES (MOCKS) ===
    protected readonly Mock<IKeyProvider> _defaultKeyProviderMock;
    protected readonly Mock<IOptions<GlitchCryptOptions>> _defaultOptionsMock;
    #region === PROPERTIES (INPUT DATA) ===
    public static IEnumerable<object[]> ValidPlainTexts => new List<object[]>
    {
        // --- BASIC AND BOUNDARY LENGTHS ---
        new object[] { "A", "user-id-001" },                                     // Min length
        new object[] { " ", "context-empty-space" },                             // Whitespace
        new object[] { new string('X', 1024), "doc-type-standard" },             // 1 KB
        new object[] { new string('B', 10000), "system-logs-batch" },            // 10 KB
        // --- LARGE DATA (1 MB+) ---
        new object[] { new string('M', 1024 * 1024), "large-blob-id-99" },       // 1 MB ASCII
        new object[] { string.Concat(Enumerable.Repeat("🚀", 256 * 1024)), "emoji-storage" }, // 1 MB UTF-8
        new object[] { new string(' ', 1024 * 1024), "padding-test" },           // 1 MB Whitespace
        // --- UNICODE AND MULTIBYTE CHARACTERS ---
        new object[] { "Привіт, Світе!", "lang-ua" },                             // Cyrillic
        new object[] { "你好，世界", "lang-ch" },                                  // Chinese
        new object[] { "नमस्ते दुनिया", "lang-hi" },                                  // Hindi
        new object[] { "مرحبا بالعالم", "direction-rtl" },                        // Arabic
        new object[] { "שָׁלוֹם", "context-hebrew" },                               // Hebrew
        // --- NORMALIZATION (NFC vs NFD) ---
        // Для однакових текстів у різних формах нормалізації ми використовуємо однакове AD
        new object[] { "\u0439", "norm-test-i" },                                // 'й' (NFC)
        new object[] { "\u0438\u0306", "norm-test-i" },                          // 'и' + '◌̆' (NFD)
        new object[] { "é", "norm-test-e" },                                     // 'é'
        new object[] { "e\u0301", "norm-test-e" },                               // 'e' + '◌́'
        // --- SPECIAL CHARACTERS AND EMOJIS ---
        new object[] { "🚀🔥💻", "social-media-post" },                           // Surrogate pairs
        new object[] { "Zero\0Width\u200BSpace", "binary-edge-case" },           // Null-terminators
        new object[] { "\u202Ereversed", "security-bidi-test" },                 // Bidi Override
        new object[] { "~!@#$%^&*()_+`1234567890-={}|[]\\:\"<>?,./", "all-symbols" },
        // --- STRUCTURED FORMATS (JSON, XML, SQL) ---
        new object[] { "{\"id\":123,\"name\":\"John\"}", "application/json" },   // JSON
        new object[] { "<user id='1'>Content</user>", "application/xml" },        // XML
        new object[] { "SELECT * FROM Users;", "query-metadata" },               // SQL
        new object[] { "https://example.com/api", "url-endpoint" },               // URL
        // --- WHITESPACE AND CONTROL CHARACTERS ---
        new object[] { "\t\t\n\r  Text with breaks  \n", "formatting-test" },    // Control chars
        new object[] { new string('\u0001', 100), "low-level-ctrl" },            // Non-printable
        new object[] { "   ", "only-spaces" },                                   // Spaces
        // --- EDGE CASE: ASSOCIATED DATA VARIATIONS ---
        new object[] { "SameText", "" },                                         // Empty AD
        new object[] { "SameText", "Special-AD-Value" },                         // Same text, different AD
        new object[] { "DataWithLongAD", new string('A', 512) }                  // Very long AD
    };
    public static IEnumerable<object[]> InvalidPlainTexts => new List<object[]>
    {
        // --- NULL AND EMPTY STRINGS ---
        new object[] {null!},                                       // Null string
        new object[] {""},                                          // Empty string
    };
    public static IEnumerable<object[]> InvalidCipherTexts => new List<object[]>
    {
        // --- NULL, EMPTY ---
        new object[] {null!},                                        // Null string
        new object[] {""},                                           // Empty string
        // --- WHITESPACE ONLY ---
        new object[] {"   "},                                        // Only whitespace
        // --- INVALID BASE64 ---
        new object[] {"NotBase64!"},                                // Invalid Base64 characters
        // --- VALID BASE64 BUT INVALID PACKAGE STRUCTURE ---
        new object[] {"SGVsbG8gV29ybGQ"},                           // Valid Base64 but not a valid package (missing padding)
        new object[] {"SGVsbG8gV29ybGQ="},                          // Valid Base64 but not a valid package (too short)
        new object[] {"SGVsbG8gV29ybGQ=="},                         // Valid Base64 but not a valid package (too short)
    };
    #endregion
    /* */

    // === CONSTRUCTORS === /* */
    protected EncryptionTestBase(byte strategyId, ushort keyVersion, int keySize)
    {
        // Initialize default strategy ID and key version for tests
        _defaultStrategyId = strategyId;
        _encryptionStrategySnapshot = EncryptionStrategyProvider.GetStrategy(strategyId);
        _defaultKeyVersionDefault = keyVersion;
        _options = new GlitchCryptOptions
        {
            TargetEncryptionStrategyId = strategyId,
            TargetEncryptionKeyVersion = keyVersion,
        };

        // Mocking the options and key provider for tests
        _defaultOptionsMock = new Mock<IOptions<GlitchCryptOptions>>();
        _defaultOptionsMock.Setup(o => o.Value).Returns(_options);
        _defaultKeyProviderMock = new Mock<IKeyProvider>();
        _defaultKeyProviderMock.Setup(x => x.GetEncryptionKey(It.IsAny<ushort>())).Returns((ushort v) => Enumerable.Range(v, keySize).Select(i => (byte)i).ToArray()); // non-zero, distinct per version

        // Create an instance of the EncryptionService with mocked dependencies
        _defaultEncryptionService = new EncryptionService(_defaultOptionsMock.Object, _defaultKeyProviderMock.Object);
    }
    /* */

    // === METHODS (HELPERS) === /* */
    // Helper methods to validate package structure and content
    protected bool IsPackageMinLengthValid(string cipherText, int saltSize, int nonceSize, int tagSize)
    {
        var fullPackage = Convert.FromBase64String(cipherText);

        // Check if the package is long enough to contain the header
        int minLength = _base64HeaderOffset + saltSize + nonceSize + tagSize;
        return fullPackage.Length >= minLength;
    }
    // Helper method to validate the package header (strategy ID and key version)
    protected bool IsPackageHeaderValid(string cipherTextBase64, byte strategyId, ushort keyVersion)
    {
        var fullPackage = Convert.FromBase64String(cipherTextBase64);

        // Check if the package is long enough to contain the header
        if (fullPackage.Length < _base64HeaderOffset) return false;

        // Check strategy ID and key version
        ushort _keyVersion = (ushort)((fullPackage[1] << 8) | fullPackage[2]);
        return fullPackage[0] == strategyId && _keyVersion == keyVersion;
    }
    // Helper method to create an instance of the EncryptionService with mocked dependencies
    protected EncryptionService GetEncryptionService(IOptions<GlitchCryptOptions> options, IKeyProvider keyProvider) => new EncryptionService(options, keyProvider);
    // Helper method to generate a large string of specified size in megabytes (for performance testing)
    protected string GenerateLargeString(int sizeInMb)
    {
        char[] chars = new char[sizeInMb * 1024 * 1024 / 2];
        Array.Fill(chars, 'A');
        return new string(chars);
    }
    /* */

    // === TESTS === /* */
    #region === TESTS (GENERAL ENCRYPTION) === /* */
    // === TESTS (ENCRYPTION VALID EXPECTATIONS) ===
    [Theory]
    [MemberData(nameof(ValidPlainTexts))]
    // Перевірка що шифрування валідного plain text генерує пакет, який відповідає мінімальним вимогам до структури (header + salt + nonce + tag)
    public void Encrypt_ShouldProduceValidPackage_WhenPlainTextIsValid(string plainText, string _)
    {
        // Encrypt the plain text and get the cipher result
        var cipherResult = _defaultEncryptionService.EncryptTarget(plainText);

        // Act
        string cipherText = cipherResult.FullCipher;
        Assert.NotEmpty(cipherText);
        Assert.True(IsPackageMinLengthValid(cipherText, _encryptionStrategySnapshot.SaltSize, _encryptionStrategySnapshot.NonceSize, _encryptionStrategySnapshot.TagSize), "Cipher text does not meet minimum length requirements.");
    }

    [Theory]
    [MemberData(nameof(ValidPlainTexts))]
    // Перевірка що шифрування валідного plain text з associated data генерує пакет, який відповідає мінімальним вимогам до структури (header + salt + nonce + tag)
    public void Encrypt_ShouldProduceValidPackage_WhenPlainTextIsValid_WithAssociatedData(string plainText, string associatedData)
    {
        // Encrypt the plain text and get the cipher result
        var cipherResult = _defaultEncryptionService.EncryptTarget(plainText, associatedData);

        // Act
        string cipherText = cipherResult.FullCipher;
        Assert.NotEmpty(cipherText);
        if (!IsPackageMinLengthValid(cipherText, _encryptionStrategySnapshot.SaltSize, _encryptionStrategySnapshot.NonceSize, _encryptionStrategySnapshot.TagSize))
            Assert.Fail("Cipher text does not meet minimum length requirements for a valid package.");
    }

    [Theory]
    [MemberData(nameof(ValidPlainTexts))]
    // Перевірка що шифрування валідного plain text генерує пакет, який містить правильний header з очікуваним strategy ID та key version
    public void Encrypt_ShouldIncludeCorrectHeader_WhenPlainTextIsValid(string plainText, string _)
    {
        // Encrypt the plain text and get the cipher result
        var cipherResult = _defaultEncryptionService.EncryptTarget(plainText!);

        // Act
        string cipherText = cipherResult.FullCipher;
        Assert.NotEmpty(cipherText);
        if (!IsPackageHeaderValid(cipherText, _defaultStrategyId, _defaultKeyVersionDefault))
            Assert.Fail("Cipher text header does not contain the expected strategy ID and key version.");
    }

    [Theory]
    [MemberData(nameof(ValidPlainTexts))]
    // Перевірка що шифрування валідного plain text з associated data генерує пакет, який містить правильний header з очікуваним strategy ID та key version
    public void Encrypt_ShouldIncludeCorrectHeader_WhenPlainTextIsValid_WithAssociatedData(string plainText, string associatedData)
    {
        // Encrypt the plain text and get the cipher result
        var cipherResult = _defaultEncryptionService.EncryptTarget(plainText!, associatedData!);
        // Act
        string cipherText = cipherResult.FullCipher;
        Assert.NotEmpty(cipherText);
        if (!IsPackageHeaderValid(cipherText, _defaultStrategyId, _defaultKeyVersionDefault))
            Assert.Fail("Cipher text header does not contain the expected strategy ID and key version.");
    }

    [Fact]
    // Перевірка що шифрування одного і того ж plain text двічі генерує різні cipher text (через випадковість salt та nonce), але з однаковим header
    public void Encrypt_ShouldProduceDifferentCipherTexts_ForSamePlainText()
    {
        // Plain texts for testing
        string plainText = "Same plain text";
        var cipherResult1 = _defaultEncryptionService.EncryptTarget(plainText);
        var cipherResult2 = _defaultEncryptionService.EncryptTarget(plainText);

        // Act
        Assert.NotEqual(cipherResult1.FullCipher, cipherResult2.FullCipher);
        Assert.Equal(cipherResult1.Header, cipherResult2.Header); // Header should be the same since strategy ID and key version are the same
    }

    [Fact]
    // Перевірка що шифрування одного і того ж plain text з однаковим associated data двічі генерує різні cipher text (через випадковість salt та nonce), але з однаковим header
    public void Encrypt_ShouldProduceDifferentCipherTexts_ForSamePlainTextAndAssociatedData()
    {
        // Plain text and associated data for testing
        string plainText = "Same plain text";
        string associatedData = "Same associated data";

        var cipherResult1 = _defaultEncryptionService.EncryptTarget(plainText, associatedData);
        var cipherResult2 = _defaultEncryptionService.EncryptTarget(plainText, associatedData);
        // Act
        Assert.NotEqual(cipherResult1.FullCipher, cipherResult2.FullCipher);
        Assert.Equal(cipherResult1.Header, cipherResult2.Header); // Header should be the same since strategy ID and key version are the same
    }

    [Fact]
    // Перевірка що шифрування різних plain text генерує різні cipher text, але з однаковим header
    public void Encrypt_ShouldProduceDifferentCipherTexts_ForDifferentPlainTexts()
    {
        // Plain texts for testing
        string plainText1 = "Same plain text 1";
        string plainText2 = "Same plain text 2";

        var cipherResult1 = _defaultEncryptionService.EncryptTarget(plainText1);
        var cipherResult2 = _defaultEncryptionService.EncryptTarget(plainText2);

        // Act
        Assert.NotEqual(cipherResult1.FullCipher, cipherResult2.FullCipher);
        Assert.Equal(cipherResult1.Header, cipherResult2.Header); // Header should be the same since strategy ID and key version are the same
    }

    [Fact]
    // Перевірка що шифрування різних plain text з різним associated data генерує різні cipher text, але з однаковим header
    public void Encrypt_ShouldProduceDifferentCipherTexts_ForDifferentPlainTextAndDifferentAssociatedData()
    {
        // Plain texts for testing
        string plainText1 = "Same plain text 1";
        string associatedData1 = "associated-data-1";
        string plainText2 = "Same plain text 2";
        string associatedData2 = "associated-data-2";

        var cipherResult1 = _defaultEncryptionService.EncryptTarget(plainText1, associatedData1);
        var cipherResult2 = _defaultEncryptionService.EncryptTarget(plainText2, associatedData2);

        // Act
        Assert.NotEqual(cipherResult1.FullCipher, cipherResult2.FullCipher);
        Assert.Equal(cipherResult1.Header, cipherResult2.Header); // Header should be the same since strategy ID and key version are the same
    }

    [Fact]
    // Перевірка що шифрування різних plain text з однаковим associated data генерує різні cipher text, але з однаковим header
    public void Encrypt_ShouldProduceDifferentCipherTexts_ForDifferentPlainTextAndSameAssociatedData()
    {
        // Plain texts for testing
        string associatedData = "associated-data-1";
        string plainText1 = "Same plain text 1";
        string plainText2 = "Same plain text 2";

        var cipherResult1 = _defaultEncryptionService.EncryptTarget(plainText1, associatedData);
        var cipherResult2 = _defaultEncryptionService.EncryptTarget(plainText2, associatedData);

        // Act
        Assert.NotEqual(cipherResult1.FullCipher, cipherResult2.FullCipher);
        Assert.Equal(cipherResult1.Header, cipherResult2.Header); // Header should be the same since strategy ID and key version are the same
    }

    // === TESTS (ENCRYPTION INVALID EXPECTATIONS) ===
    [Theory]
    [MemberData(nameof(InvalidPlainTexts))]
    // Перевірка що шифрування невалідного plain text (null, empty, whitespace) викликає GlitchCryptException
    public void Encrypt_ShouldThrowException_WhenPlainTextIsInvalid(string? invalidText)
    {
        // Act & Assert
        Assert.Throws<GlitchCryptException>(() => _defaultEncryptionService.EncryptTarget(invalidText!));
    }
    #endregion /* */

    #region === TEST (ENCRYPTION-DECRYPTION CONSISTENCY) === /* */
    // === TESTS (ENCRYPTION-DECRYPTION CONSISTENCY) ===
    [Theory]
    [MemberData(nameof(ValidPlainTexts))]
    // Перевірка що шифрування та наступне розшифрування валідного plain text повертає оригінальний plain text
    public void EncryptAndDecrypt_ShouldRestoreOriginalTextCorrectly(string expectedText, string _)
    {
        // Arrange & Act
        var cipherResult = _defaultEncryptionService.EncryptTarget(expectedText);
        var decryptResult = _defaultEncryptionService.Decrypt(cipherResult.FullCipher);

        // Assert
        Assert.Equal(expectedText, decryptResult.PlainText);
    }

    [Theory]
    [MemberData(nameof(ValidPlainTexts))]
    // Перевірка що шифрування та наступне розшифрування валідного plain text з associated data повертає оригінальний plain text
    public void EncryptAndDecrypt_ShouldRestoreOriginalText_WhenAssociatedDataMatches(string plainText, string associatedData)
    {
        // Act
        var cipherResult = _defaultEncryptionService.EncryptTarget(plainText, associatedData);
        var decryptResult = _defaultEncryptionService.Decrypt(cipherResult.FullCipher, associatedData);

        // Assert
        Assert.Equal(plainText, decryptResult.PlainText);
    }

    [Fact]
    // Перевірка що шифрування та наступне розшифрування різного plain text з однаковим associated data не повертає оригінальний plain text
    public void Encrypt_WithSameAssociatedData_ShouldProduceDifferentCiphersAndDecryptCorrectly()
    {
        // Arrange
        string associatedData = "Same associated data";
        string plainText1 = "Some text";
        string plainText2 = "Text 2";

        // Act
        var cipherResult1 = _defaultEncryptionService.EncryptTarget(plainText1, associatedData);
        var cipherResult2 = _defaultEncryptionService.EncryptTarget(plainText2, associatedData);

        var decryptResult1 = _defaultEncryptionService.Decrypt(cipherResult1.FullCipher, associatedData);
        var decryptResult2 = _defaultEncryptionService.Decrypt(cipherResult2.FullCipher, associatedData);

        // Assert
        // Перевіряємо, що шифротексти різні (це важливо для безпеки)
        Assert.NotEqual(cipherResult1.FullCipher, cipherResult2.FullCipher);

        // Перевіряємо точність відновлення даних
        Assert.Equal(plainText1, decryptResult1.PlainText);
        Assert.Equal(plainText2, decryptResult2.PlainText);
    }

    [Fact]
    // Перевірка цілісності Associated Data: навіть мінімальна зміна в AD має призводити до помилки дешифрування
    public void Decrypt_ShouldThrowException_WhenAssociatedDataIsTampered()
    {
        // Arrange
        string plainText = "Sensitive data";
        string originalAd = "user-session-12345";

        // 1. Шифруємо з оригінальним AD
        var cipherResult = _defaultEncryptionService.EncryptTarget(plainText, originalAd);

        // 2. Створюємо "зіпсований" AD (змінюємо всього один символ або біт)
        // Наприклад, міняємо '5' на '6' у кінці рядка
        string tamperedAd = originalAd.Substring(0, originalAd.Length - 1) + "6";

        // Act & Assert
        // Навіть якщо FullCipher ідеально правильний, зміна AD робить пакет невалідним
        Assert.Throws<GlitchCryptException>(() => _defaultEncryptionService.Decrypt(cipherResult.FullCipher, tamperedAd));
    }

    [Fact]
    // Перевірка що шифрування та наступне розшифрування з неправильним associated data викликає GlitchCryptException
    public void Decrypt_WithWrongAssociatedData_ShouldThrowException()
    {
        // Arrange
        string associatedData1 = "Associated data 1";
        string associatedData2 = "Associated data 2-123";
        string plainText = "Some text";

        var cipherResult1 = _defaultEncryptionService.EncryptTarget(plainText, associatedData1);

        // Act & Assert

        // 1. Перевіряємо, що при зміні AD дешифрування неможливе (основна мета тесту)
        Assert.Throws<GlitchCryptException>(() => _defaultEncryptionService.Decrypt(cipherResult1.FullCipher, associatedData2));

        // 2. Перевіряємо, що з правильним AD все працює
        var decryptResult = _defaultEncryptionService.Decrypt(cipherResult1.FullCipher, associatedData1);
        Assert.Equal(plainText, decryptResult.PlainText);
    }

    [Fact]
    // Перевірка що шифрування та наступне розшифрування з пошкодженим cipher text (змінений байт) викликає GlitchCryptException
    public void Decrypt_ShouldThrowException_WhenPackageIntegrityIsCompromised()
    {
        // Arrange
        string plainText = "Top secret information";
        string associatedData = "context-id-42";

        // 1. Отримуємо валідний пакет
        var cipherResult = _defaultEncryptionService.EncryptTarget(plainText, associatedData);

        // 2. Декодуємо Base64 у масив байтів для маніпуляцій
        byte[] packageBytes = Convert.FromBase64String(cipherResult.FullCipher);

        // 3. Змінюємо останній байт (це гарантовано частина Tag або CipherText)
        // Використовуємо XOR, щоб просто інвертувати один біт
        packageBytes[^1] ^= 0x01;

        // 4. Кодуємо назад у Base64
        string tamperedCipher = Convert.ToBase64String(packageBytes);

        // Act & Assert
        // Система має розпізнати, що дані були змінені, і викинути GlitchCryptException
        Assert.Throws<GlitchCryptException>(() => _defaultEncryptionService.Decrypt(tamperedCipher, associatedData));
    }

    [Theory]
    [MemberData(nameof(InvalidCipherTexts))]
    // Перевірка що спроба дешифрування невалідного шифротексту (null, empty, whitespace, не Base64, або Base64 але з неправильною структурою пакету) викликає GlitchCryptException
    public void Decrypt_ShouldThrowException_WhenCipherTextIsMalformed(string invalidCipher)
    {
        Assert.Throws<GlitchCryptException>(() => _defaultEncryptionService.Decrypt(invalidCipher));
    }
    #endregion /* */
    /* */
}