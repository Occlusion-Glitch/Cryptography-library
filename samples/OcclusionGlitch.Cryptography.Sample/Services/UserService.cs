using OcclusionGlitch.Cryptography.Contracts.Interfaces;
using OcclusionGlitch.Cryptography.Sample.Data;

namespace OcclusionGlitch.Cryptography.Sample.Services;

/// <summary>
/// Typical application service that combines the three library services. It shows the recommended pattern for every operation:
/// write with the target settings, read anything, and rotate stale values opportunistically when they are touched.
/// </summary>
public sealed class UserService(
    IEncryptionService encryption,
    IHashService hashing,
    IBlindIndexService blindIndex,
    InMemoryUserStore store)
{
    // === CLIENT METHODS === /* */
    public UserRecord Register(string email, string password)
    {
        var id = Guid.NewGuid();
        var user = new UserRecord
        {
            Id = id,
            // Binding the user ID as associated data prevents copying one user's cipher into another user's row
            EmailCipher = encryption.Encrypt(email, associatedData: id.ToString()),
            // normalize: true (default) -> lookups ignore case, surrounding whitespace and invisible characters
            EmailIndex = blindIndex.CreateIndex(email),
            PasswordHash = hashing.Hash(password)
        };
        store.Add(user);
        return user;
    }

    public UserRecord? FindByEmail(string email)
    {
        // Search for every index version the e-mail may currently be stored under (target first, then legacy ones)
        var user = store.FindByEmailIndex(blindIndex.CreateSearchIndices(email));

        // Found through a legacy index -> replace it, so the legacy version can eventually be removed from configuration
        if (user is not null && blindIndex.RequiresRotation(user.EmailIndex))
            user.EmailIndex = blindIndex.CreateIndex(email);

        return user;
    }

    public bool Login(string email, string password)
    {
        var user = FindByEmail(email);
        if (user is null)
        {
            // Hash anyway, so the response time does not reveal whether the account exists
            _ = hashing.Hash(password);
            return false;
        }

        // TryVerify: a corrupted value in the database means "login failed", not a server error
        if (!hashing.TryVerify(password, user.PasswordHash, out var result))
            return false;

        // A password hash can only be rotated here: this is the only moment the plain password is known
        if (result.IsMatch && result.RequiresRotation)
            user.PasswordHash = hashing.Hash(password);

        return result.IsMatch;
    }

    public string ReadEmail(UserRecord user)
    {
        var (email, requiresRotation) = encryption.Decrypt(user.EmailCipher, associatedData: user.Id.ToString());

        if (requiresRotation)
            user.EmailCipher = encryption.Encrypt(email, associatedData: user.Id.ToString());

        return email;
    }

    /// <summary>
    /// Counts stale values without decrypting anything. <c>RequiresRotation</c> only reads the package header, so this is cheap
    /// enough for a health check or a dashboard.
    /// </summary>
    public RotationStatus GetRotationStatus() => new(
        Emails: store.All.Count(u => encryption.RequiresRotation(u.EmailCipher)),
        EmailIndices: store.All.Count(u => blindIndex.RequiresRotation(u.EmailIndex)),
        Passwords: store.All.Count(u => hashing.RequiresRotation(u.PasswordHash)),
        Total: store.All.Count);

    /// <summary>
    /// Background job: re-encrypts and re-indexes every stale record. Password hashes are skipped on purpose:
    /// they need the plain password and are rotated on the user's next successful <see cref="Login"/>.
    /// </summary>
    public int RotateStoredData()
    {
        int rotated = 0;
        foreach (var user in store.All.Where(u => encryption.RequiresRotation(u.EmailCipher) || blindIndex.RequiresRotation(u.EmailIndex)))
        {
            // ReadEmail re-encrypts if needed and gives us the plain e-mail to rebuild the index
            var email = ReadEmail(user);
            user.EmailIndex = blindIndex.CreateIndex(email);
            rotated++;
        }
        return rotated;
    }
    /* */
}

/// <summary>Number of records whose protected values were produced with outdated settings.</summary>
public sealed record RotationStatus(int Emails, int EmailIndices, int Passwords, int Total);
