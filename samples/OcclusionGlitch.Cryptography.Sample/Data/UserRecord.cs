namespace OcclusionGlitch.Cryptography.Sample.Data;

/// <summary>
/// A database row as the application would store it. Only protected values are persisted — never the plain e-mail or password.
/// </summary>
public sealed class UserRecord
{
    // === PROPERTIES === /* */
    public Guid Id { get; init; }
    /// <summary>The e-mail encrypted with <c>IEncryptionService.Encrypt</c> (the user ID is bound as associated data).</summary>
    public required string EmailCipher { get; set; }
    /// <summary>Blind index of the e-mail from <c>IBlindIndexService.CreateIndex</c>, used for exact-match lookups.</summary>
    public required string EmailIndex { get; set; }
    /// <summary>Password hash from <c>IHashService.Hash</c>.</summary>
    public required string PasswordHash { get; set; }
    /* */
}
