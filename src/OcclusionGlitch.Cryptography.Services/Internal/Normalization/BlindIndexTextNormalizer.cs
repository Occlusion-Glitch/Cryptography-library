using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using System.Globalization;
using System.Text;

namespace OcclusionGlitch.Cryptography.Services.Internal.Normalization;

/// <summary>
/// Produces the canonical text that is fed into the blind index HMAC.
/// The rules below are part of the stored index format: changing them makes existing indices unsearchable.
/// </summary>
internal static class BlindIndexTextNormalizer
{
    // === CLIENT METHODS === /* */
    /// <summary>
    /// Returns the canonical form of <paramref name="plainText"/>.
    /// <list type="bullet">
    /// <item><c>normalize = false</c>: Unicode NFC only (exact match, case- and whitespace-sensitive).</item>
    /// <item><c>normalize = true</c>: NFKC → remove invisible format characters (Unicode category Cf: zero-width space/joiners,
    /// soft hyphen, BOM, bidi marks) → trim → collapse every whitespace run into a single space (U+0020)
    /// → lower-case (invariant culture) → NFKC again (lower-casing may produce non-normalized sequences).</item>
    /// </list>
    /// Lower-casing is not full Unicode case folding: e.g. "STRASSE" and "straße" stay different.
    /// </summary>
    /// <exception cref="GlitchCryptException">Thrown if normalization leaves no characters.</exception>
    public static string Canonicalize(string plainText, bool normalize)
    {
        if (!normalize)
            return plainText.Normalize(NormalizationForm.FormC);

        string compatible = plainText.Normalize(NormalizationForm.FormKC);
        string canonical = StripFormatAndCollapseWhitespace(compatible)
            .ToLowerInvariant()
            .Normalize(NormalizationForm.FormKC);

        if (canonical.Length == 0)
            throw new GlitchCryptException("Plain text is empty after normalization.");
        return canonical;
    }
    /* */

    // === PRIVATE METHODS === /* */
    /// <summary>
    /// Removes invisible format characters (Cf), trims the text and replaces every run of whitespace with a single U+0020 space.
    /// Iterates over Unicode scalar values (runes) so supplementary-plane characters are classified correctly.
    /// </summary>
    private static string StripFormatAndCollapseWhitespace(string text)
    {
        var builder = new StringBuilder(text.Length);
        Span<char> buffer = stackalloc char[2];
        bool pendingSpace = false;
        foreach (Rune rune in text.EnumerateRunes())
        {
            // Invisible characters are dropped entirely and do not break a whitespace run
            if (Rune.GetUnicodeCategory(rune) == UnicodeCategory.Format)
                continue;

            if (Rune.IsWhiteSpace(rune))
            {
                // Leading whitespace is dropped; inner runs become one space; trailing whitespace is never emitted
                pendingSpace = builder.Length > 0;
                continue;
            }
            if (pendingSpace)
            {
                builder.Append(' ');
                pendingSpace = false;
            }
            int written = rune.EncodeToUtf16(buffer);
            builder.Append(buffer.Slice(0, written));
        }
        return builder.ToString();
    }
    /* */
}
