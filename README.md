# OcclusionGlitch.Cryptography

Field-level encryption, password hashing and searchable blind indexes for .NET 10, with key rotation built in.

- **Encryption** — AES-GCM or ChaCha20-Poly1305 with a per-message key derived by HKDF; optional associated data binds a cipher to its context (e.g. the record ID).
- **Hashing** — Argon2id or PBKDF2 with a secret pepper; passwords are NFKC-normalized (NIST SP 800-63B).
- **Blind indexes** — deterministic HMAC values for exact-match search over encrypted columns, optionally case- and whitespace-insensitive.
- **Rotation** — every stored value carries its strategy and key version, so you can change algorithms or keys without downtime and re-protect data lazily.

All three services share the same shape: create with the current *target* settings, read anything, and ask `RequiresRotation(...)` to find stale values.

## When to use it

**A good fit when you:**

- store personal data (e-mails, phone numbers, IDs) **encrypted in the database for years** and need to rotate keys or switch algorithms without downtime;
- need to **find records by an encrypted value** (exact match, e.g. log in by e-mail or look up a phone number) — this is what blind indexes are for;
- want **one configuration, one key provider and one rotation model** for encryption, password hashing and search instead of three unrelated libraries;
- want stored values to be **self-describing** (strategy and key version in every value), so a background job can find and re-protect stale data with `RequiresRotation(...)` without decrypting anything.

**Probably not the right choice when you need:**

| Need | Better option |
|---|---|
| Only short-lived encryption (cookies, tokens, anti-forgery) | ASP.NET Core Data Protection — built in, manages its own key ring. Microsoft notes it is not primarily intended for indefinite persistence of data, which is the case this library covers. |
| Only password hashing in an ASP.NET Core Identity app | Identity's `PasswordHasher<TUser>` — already integrated and signals when a re-hash is needed. |
| Transparent column encryption in EF Core (mark a property, done) | An EF Core value-converter based encryption package, or SQL Server Always Encrypted. This library has no EF Core integration yet: you call the services yourself. |
| Search beyond exact match (`LIKE`, prefix, ranges, sorting) | Blind indexes only support equality. Consider a dedicated searchable-encryption solution or keep such fields unencrypted if acceptable. |
| An independently audited or certified (e.g. FIPS 140) implementation | Platform or vendor libraries with a certification. This library uses the .NET cryptographic primitives, but its own code has **not been independently audited**. |
| Fetching keys from a remote KMS on every call | `IKeyProvider` is synchronous; load and cache the keys at startup (the recommended pattern) or use a KMS SDK directly. |

## Packages

| Package | Contents | Install it when |
|---|---|---|
| `OcclusionGlitch.Cryptography` | DI registration (`AddGlitchCryptography`) | always — the entry point, brings the other two |
| `OcclusionGlitch.Cryptography.Contracts` | interfaces, options, result types | a layer needs only the abstractions |
| `OcclusionGlitch.Cryptography.Services` | implementations | (comes as a dependency) |

## Installation

The packages are currently published to GitHub Packages. GitHub requires authentication even for reading, so create a personal access token (classic) with the `read:packages` scope and expose it as an environment variable, e.g. `GITHUB_PACKAGES_TOKEN`.

Add the feed in a `nuget.config` next to your solution:

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="occlusion-glitch" value="https://nuget.pkg.github.com/Occlusion-Glitch/index.json" />
  </packageSources>
  <packageSourceCredentials>
    <occlusion-glitch>
      <add key="Username" value="YOUR_GITHUB_USERNAME" />
      <add key="ClearTextPassword" value="%GITHUB_PACKAGES_TOKEN%" />
    </occlusion-glitch>
  </packageSourceCredentials>
  <!-- Required if the solution uses central package management -->
  <packageSourceMapping>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
    <packageSource key="occlusion-glitch"><package pattern="OcclusionGlitch.*" /></packageSource>
  </packageSourceMapping>
</configuration>
```

```shell
dotnet add package OcclusionGlitch.Cryptography
```

## Quick start

**1. Configuration** (`appsettings.json`). All values are optional; the defaults are shown. Invalid values stop the application at startup.

```json
{
  "GlitchCrypt": {
    "TargetEncryptionStrategyId": 20,
    "TargetEncryptionKeyVersion": 1,
    "TargetHashStrategyId": 20,
    "TargetBlindIndexStrategyId": 2,
    "TargetPepperKeyVersion": 1,
    "LegacyBlindIndexVersions": []
  }
}
```

**2. A key provider.** The library never stores keys; it asks `IKeyProvider` for a key by version. Load the keys from a secret store and return them as byte arrays (any length; 32 random bytes is a good choice). Returning cached arrays is safe — the library only reads them.

```csharp
public sealed class MyKeyProvider(IConfiguration configuration) : IKeyProvider
{
    public byte[] GetEncryptionKey(ushort keyVersion) => Load($"Keys:Encryption:{keyVersion}");
    public byte[] GetPepperKey(ushort keyVersion) => Load($"Keys:Pepper:{keyVersion}");

    private byte[] Load(string key) => Convert.FromBase64String(
        configuration[key] ?? throw new KeyNotFoundException($"{key} is not configured."));
}
```

**3. Registration.**

```csharp
builder.Services
    .AddGlitchCryptography(builder.Configuration.GetSection("GlitchCrypt"))
    .AddKeyProvider<MyKeyProvider>();
```

Then inject `IEncryptionService`, `IHashService` and `IBlindIndexService` (all singletons).

## Usage

### Encryption

```csharp
string cipher = encryption.Encrypt(email, associatedData: user.Id.ToString());

var (plainText, requiresRotation) = encryption.Decrypt(cipher, associatedData: user.Id.ToString());
if (requiresRotation)
    user.EmailCipher = encryption.Encrypt(plainText, associatedData: user.Id.ToString());

// Returns false instead of throwing on a malformed or tampered package / wrong associated data
if (encryption.TryDecrypt(cipher, out var result, user.Id.ToString()))
    Use(result.PlainText);
```

Associated data is authenticated but not stored: pass exactly the same value to `Decrypt`. `null` and `""` are equivalent.

### Password hashing

```csharp
user.PasswordHash = hashing.Hash(password);

// TryVerify returns false (instead of throwing) when the stored hash is corrupted
if (hashing.TryVerify(password, user.PasswordHash, out var result) && result.IsMatch)
{
    if (result.RequiresRotation)
        user.PasswordHash = hashing.Hash(password); // the only moment the plain password is known
    SignIn(user);
}
```

Case and whitespace are significant in passwords. Hash the password even when the user does not exist, so the response time does not reveal which accounts exist, and rate-limit the login endpoint.

### Blind indexes

```csharp
// On insert / update
user.EmailIndex = blindIndex.CreateIndex(email);

// On search: every index the value may currently be stored under (target first, then legacy versions)
IReadOnlyList<string> indices = blindIndex.CreateSearchIndices(email);
var found = db.Users.FirstOrDefault(u => indices.Contains(u.EmailIndex)); // WHERE EmailIndex IN (...)

if (found is not null && blindIndex.RequiresRotation(found.EmailIndex))
    found.EmailIndex = blindIndex.CreateIndex(email);
```

`normalize: true` (default) applies NFKC, removes invisible characters (zero-width spaces, soft hyphens, BOM), trims, collapses whitespace and lower-cases, so `" User@Mail.COM "` and `"user@mail.com"` match. Pass `normalize: false` for case-sensitive values such as codes or tokens. The flag is not stored in the index: always index and search a field with the same value.

## Key rotation

1. Add the new key version to your key store; **keep the old versions**.
2. Point the targets at it, e.g. `TargetEncryptionKeyVersion: 2`, `TargetPepperKeyVersion: 2`.
3. Add the previous blind index pair to `LegacyBlindIndexVersions`, so existing records stay findable:
   ```json
   "LegacyBlindIndexVersions": [ { "StrategyId": 2, "PepperKeyVersion": 1 } ]
   ```
4. Old data keeps working. Re-protect it lazily (the snippets above) and/or with a background job that uses `RequiresRotation(...)` — it only reads the header, no key is needed.
5. Password hashes can only be rotated on the user's next successful login.
6. When nothing references an old version anymore (`RequiresRotation` is false everywhere), remove it from `LegacyBlindIndexVersions` and from the key store.

If a legacy pepper key is unavailable, that legacy index version is skipped and an error is logged, so a stale configuration entry does not break every search.

Changing a *strategy* works the same way: set the new target strategy ID and keep the old one supported until all data is rotated.

## Strategies

Bold IDs are the defaults. Output length is the length of the returned Base64 string, i.e. the column size you need.

| Service | ID | Algorithm | Output length (characters) | Notes |
|---|---|---|---|---|
| Encryption | 1 | AES-128-GCM, HKDF-SHA256 | depends on the text, see below | |
| | 2 | AES-256-GCM, HKDF-SHA256 | depends on the text, see below | |
| | 3 | AES-256-GCM, HKDF-SHA512 | depends on the text, see below | |
| | **20** | ChaCha20-Poly1305, HKDF-SHA512 | depends on the text, see below | checked for platform support at startup |
| Hashing | 1 | PBKDF2-HMAC-SHA256, 600 000 iterations | 68 | |
| | **20** | Argon2id, 32 MiB, 3 iterations, parallelism 1 | 68 | |
| Blind index | 1 | HMAC-SHA256, 32 bytes | 48 | |
| | **2** | HMAC-SHA256 truncated to 16 bytes | 28 | |
| | 3 | HMAC-SHA512, 64 bytes | 92 | |

### Encrypted value length

The length depends on the plain text, but not on the strategy (all encryption strategies use the same sizes). It is calculated in two steps:

**1. Bytes in the package.** A fixed part plus the encrypted text:

```
header 3 + salt 16 + nonce 12 + tag 16  = 47 bytes (always the same)
+ encrypted text                        = as many bytes as the plain text takes in UTF-8
                                          (1 byte per ASCII character, 2 per Cyrillic letter)
```

**2. Characters in Base64.** Base64 turns every 3 bytes into 4 characters. An incomplete last group still takes 4 characters (it is padded with `=`), so the number of groups is rounded **up**.

Example for `john.doe@example.com` (20 ASCII characters = 20 bytes):

```
bytes in the package:   47 + 20 = 67
groups of 3 bytes:      67 / 3 = 22.33  ->  rounded up  ->  23
characters:             23 × 4 = 92
```

For a quick estimate: Base64 is about 1⅓ times longer than the data, so `(47 + text bytes) × 1.34` is close (67 × 1.34 ≈ 90, exact: 92). Ready-made values:

| Plain text | Text bytes | Output length (characters) |
|---|---|---|
| 1 ASCII character | 1 | 64 |
| 16 ASCII characters | 16 | 84 |
| `john.doe@example.com` (20 characters) | 20 | 92 |
| 32 ASCII characters | 32 | 108 |
| 100 ASCII characters | 100 | 196 |
| 10 Cyrillic letters | 20 | 92 |

### Hash and blind index length

These do not depend on the input, so the length is fixed. The same two steps apply:

- **Hash:** header 3 + salt 16 + hash 32 = 51 bytes → 51 / 3 = 17 groups → **68** characters.
- **Blind index:** header 3 + HMAC output (32, 16 or 64 bytes) = 35, 19 or 67 bytes → **48, 28 or 92** characters.

## Stored format

Every value starts with a 3-byte header: `[strategy ID (1 byte)][key version (2 bytes, big-endian)]`. The header is bound to the ciphertext (HKDF info and associated data), so it cannot be altered. The formats are pinned by known-answer tests; existing strategy IDs never change their behavior — new behavior always gets a new ID.

## Security notes

- Keep keys in a secret store, never in source control. Losing an encryption key makes its data unrecoverable; losing a pepper key invalidates its hashes and blind indexes.
- Encryption, hashing and blind indexes use separate keys derived from your keys (HKDF with distinct labels), so reusing one pepper for hashing and indexing is safe.
- Blind indexes are deterministic by design: equal inputs produce equal indexes. Index only what you need to search for.
- Argon2id needs 32 MiB per hash; plan login throughput accordingly.
- Found a vulnerability? Please report it privately as described in [SECURITY.md](SECURITY.md).

## Sample

[`samples/OcclusionGlitch.Cryptography.Sample`](samples/OcclusionGlitch.Cryptography.Sample) is a runnable console app with a typical `UserService`: registration, login with lazy re-hashing, search by e-mail, a key rotation walkthrough and startup validation.

```shell
dotnet run --project samples/OcclusionGlitch.Cryptography.Sample
```

## Building

```shell
dotnet build
dotnet test
dotnet pack -c Release -o artifacts   # optional: -p:Version=1.2.3
```

Every push to `master` and every pull request is built, tested and pack-validated by the [CI workflow](.github/workflows/ci.yml).

## Releasing

Push a version tag; the [Publish workflow](.github/workflows/publish.yml) builds, tests and publishes all three packages to GitHub Packages with the version from the tag:

```shell
git tag v1.0.0
git push origin v1.0.0
```

Pre-release tags such as `v1.1.0-preview.1` work too. Follow semantic versioning: a breaking API change means a new major version. Changing a stored format is never done in place — it always gets a new strategy ID.

The workflow authenticates with the built-in `GITHUB_TOKEN` and requests the `packages: write` permission itself, so no secret has to be configured.

## License

[MIT](LICENSE)
