namespace OcclusionGlitch.Cryptography.Contracts.Options;

/// <summary>
/// Identifies one blind index version as a pair of strategy ID and pepper key version.
/// Both values are stored in the index header, so every pair produces a distinct index for the same input.
/// </summary>
public class BlindIndexVersionOptions
{
    // === PROPERTIES === /* */
    /// <summary> Gets or sets the blind index strategy ID used by this version. </summary>
    public byte StrategyId { get; set; }
    /// <summary> Gets or sets the pepper key version used by this version. </summary>
    public ushort PepperKeyVersion { get; set; }
    /* */
}
