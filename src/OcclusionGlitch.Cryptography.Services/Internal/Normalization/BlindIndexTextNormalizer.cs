using OcclusionGlitch.Cryptography.Contracts.Exceptions;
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
    /// <item><c>normalize = true</c>: NFKC → trim → collapse every whitespace run into a single space (U+0020)
    /// → lower-case (invariant culture) → NFKC again (lower-casing may produce non-normalized sequences).</item>
    /// </list>
    /// </summary>
    /// <exception cref="GlitchCryptException">Thrown if normalization leaves no characters.</exception>
    public static string Canonicalize(string plainText, bool normalize)
    {
        if (!normalize)
            return plainText.Normalize(NormalizationForm.FormC);

        string compatible = plainText.Normalize(NormalizationForm.FormKC);
        string canonical = CollapseWhitespace(compatible)
            .ToLowerInvariant()
            .Normalize(NormalizationForm.FormKC);

        if (canonical.Length == 0)
            throw new GlitchCryptException("Plain text is empty after normalization.");
        return canonical;
    }
    /* */

    // === PRIVATE METHODS === /* */
    /// <summary>Trims the text and replaces every run of whitespace characters with a single U+0020 space.</summary>
    private static string CollapseWhitespace(string text)
    {
        var builder = new StringBuilder(text.Length);
        bool pendingSpace = false;
        foreach (char c in text)
        {
            if (char.IsWhiteSpace(c))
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
            builder.Append(c);
        }
        return builder.ToString();
    }
    /* */
}
