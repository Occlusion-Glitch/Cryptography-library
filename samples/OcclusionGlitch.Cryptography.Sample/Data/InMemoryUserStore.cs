namespace OcclusionGlitch.Cryptography.Sample.Data;

/// <summary>
/// Stands in for a database table. Each method shows the equivalent EF Core / SQL query in its comment.
/// </summary>
public sealed class InMemoryUserStore
{
    // === PRIVATE PROPERTIES === /* */
    private readonly List<UserRecord> _users = [];
    /* */

    // === CLIENT METHODS === /* */
    public IReadOnlyList<UserRecord> All => _users;

    // db.Users.Add(user); await db.SaveChangesAsync();
    public void Add(UserRecord user) => _users.Add(user);

    // db.Users.FirstOrDefault(u => indices.Contains(u.EmailIndex))
    // SQL: SELECT * FROM Users WHERE EmailIndex IN (@index0, @index1, ...)
    public UserRecord? FindByEmailIndex(IReadOnlyList<string> indices)
        => _users.FirstOrDefault(user => indices.Contains(user.EmailIndex));
    /* */
}
