using OcclusionGlitch.Cryptography.Tests.Base;

namespace OcclusionGlitch.Cryptography.Tests.EncryptionTests.AesGcm;

public class EncryptionAesGcmV2Tests : EncryptionTestBase
{
    // === PROPERTIES === /* */
    public const int _currentKeySize = (256 / 8);
    /* */

    // === CONSTRUCTORS === /* */
    public EncryptionAesGcmV2Tests() : base(2, 1, _currentKeySize) { }
    /* */
}