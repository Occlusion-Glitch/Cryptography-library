using OcclusionGlitch.Cryptography.Contracts.Snapshots;

namespace OcclusionGlitch.Cryptography.Contracts.Interfaces;

/// <summary>
/// Provides services for generating searchable "blind" indexes over encrypted data. 
/// Supports multiple index versions to allow for consistent searching during key rotation.
/// </summary>
/// <remarks>
/// <para><b>Normalization.</b> The <c>normalize</c> flag is not stored in the index, so a field must always be indexed and searched
/// with the same value — otherwise records will not be found. Choose it per field (e.g. keep the default for emails and names, pass <c>false</c> for case-sensitive codes or tokens).</para>
/// <list type="bullet">
/// <item><c>false</c>: exact match; only Unicode NFC is applied.</item>
/// <item><c>true</c> (default): case- and whitespace-insensitive match; the text is NFKC-normalized, invisible format characters
/// (zero-width spaces, soft hyphens, BOM) are removed, it is trimmed, whitespace runs are collapsed into a single space and it is lower-cased
/// (e.g. <c>" User@Mail.COM "</c> and <c>"user@mail.com"</c> produce the same index).</item>
/// </list>
/// <para>Lower-casing is not full Unicode case folding: e.g. <c>"STRASSE"</c> and <c>"straße"</c> produce different indices.</para>
/// </remarks>
public interface IBlindIndexService
{
    // === CLIENT METHODS === /* */
    /// <summary>
    /// Generates a complete set of searchable indices (target + allowed legacy versions) for the given plain text.
    /// Use this method when performing a search query against the database to find records regardless of their rotation state.
    /// </summary>
    /// <param name="plainText">The raw data (e.g., Email, Phone) to index for searching.</param>
    /// <param name="normalize">Whether to apply case- and whitespace-insensitive normalization. Must match the value used when the field was indexed.</param>
    /// <returns>A snapshot containing all valid indices for the current search context.</returns>
    BlindIndexResultSnapshot GenerateSearchIndices(string plainText, bool normalize = true);

    /// <summary>
    /// Generates a single blind index using the current target strategy and pepper version.
    /// Use this method when inserting new records or performing a full rotation of existing ones.
    /// </summary>
    /// <param name="plainText">The raw data to index for storage.</param>
    /// <param name="normalize">Whether to apply case- and whitespace-insensitive normalization. Searches for this field must use the same value.</param>
    /// <returns>A snapshot of the primary searchable index that meets current security standards.</returns>
    BlindIndexSnapshot GenerateTargetBlindIndex(string plainText, bool normalize = true);

    /// <summary>
    /// Checks whether a stored blind index was produced with an outdated strategy or pepper version.
    /// Use it after a record is found to decide whether its index should be regenerated with <see cref="GenerateTargetBlindIndex"/>.
    /// </summary>
    /// <param name="fullBlindIndex">The full blind index (including header) stored in the database.</param>
    /// <returns><c>true</c> if the index does not match the current target strategy and pepper version.</returns>
    bool RequiresRotation(string fullBlindIndex);
    /* */
}