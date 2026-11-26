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
    /// Generates a single blind index using the current target strategy and pepper version.
    /// Use this method when inserting new records or performing a full rotation of existing ones.
    /// </summary>
    /// <param name="plainText">The raw data to index for storage.</param>
    /// <param name="normalize">Whether to apply case- and whitespace-insensitive normalization. Searches for this field must use the same value.</param>
    /// <returns>The blind index (header + keyed hash) as a Base64 string, ready to be stored.</returns>
    string CreateIndex(string plainText, bool normalize = true);

    /// <summary>
    /// Generates every index the value may currently be stored under: the target index first, followed by one index per
    /// legacy version from <c>LegacyBlindIndexVersions</c>. Use the list directly in a query, e.g. <c>WHERE EmailIndex IN (...)</c>,
    /// then call <see cref="RequiresRotation"/> on the found record's index to decide whether to replace it with <see cref="CreateIndex"/>.
    /// <para>
    /// If the pepper key of a legacy version is unavailable, that version is skipped and an error is logged (once per version),
    /// so a stale configuration entry does not break every search. A missing target pepper key still throws.
    /// </para>
    /// </summary>
    /// <param name="plainText">The raw data (e.g., Email, Phone) to search for.</param>
    /// <param name="normalize">Whether to apply case- and whitespace-insensitive normalization. Must match the value used when the field was indexed.</param>
    /// <returns>The distinct indices to search for; the first element is always the target index.</returns>
    IReadOnlyList<string> CreateSearchIndices(string plainText, bool normalize = true);

    /// <summary>
    /// Checks whether a stored blind index was produced with an outdated strategy or pepper version.
    /// Use it after a record is found to decide whether its index should be regenerated with <see cref="CreateIndex"/>.
    /// </summary>
    /// <param name="storedIndex">The full blind index (including header) stored in the database.</param>
    /// <returns><c>true</c> if the index does not match the current target strategy and pepper version.</returns>
    bool RequiresRotation(string storedIndex);
    /* */
}