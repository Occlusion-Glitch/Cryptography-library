using OcclusionGlitch.Cryptography.Tests.Base;

namespace OcclusionGlitch.Cryptography.Tests.EncryptionTests.AesGcm;

public class EncryptionChaCha20V20Tests : EncryptionTestBase
{
    // === PROPERTIES === /* */
    public const int _currentKeySize = (256 / 8);
    /* */

    // === CONSTRUCTORS === /* */
    public EncryptionChaCha20V20Tests() : base(20, 1, _currentKeySize) { }
    /* */
}