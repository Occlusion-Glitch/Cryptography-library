using OcclusionGlitch.Cryptography.Tests.Base;

namespace OcclusionGlitch.Cryptography.Tests.EncryptionTests.AesGcm;

public class EncryptionAesGcmV1Tests : EncryptionTestBase
{
    // === PROPERTIES === /* */
    public const int _currentKeySize = (128 / 8);
    /* */

    // === CONSTRUCTORS === /* */
    public EncryptionAesGcmV1Tests() : base(1, 1, _currentKeySize) { }
    /* */
}