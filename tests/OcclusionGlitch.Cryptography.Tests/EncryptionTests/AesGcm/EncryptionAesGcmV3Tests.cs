using OcclusionGlitch.Cryptography.Tests.Base;

namespace OcclusionGlitch.Cryptography.Tests.EncryptionTests.AesGcm;

public class EncryptionAesGcmV3Tests : EncryptionTestBase
{
    // === PROPERTIES === /* */
    public const int _currentKeySize = (256 / 8);
    /* */

    // === CONSTRUCTORS === /* */
    public EncryptionAesGcmV3Tests() : base(3, 1, _currentKeySize) { }
    /* */
}