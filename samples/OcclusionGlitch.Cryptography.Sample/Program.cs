using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OcclusionGlitch.Cryptography.Contracts.Exceptions;
using OcclusionGlitch.Cryptography.Kernel;
using OcclusionGlitch.Cryptography.Sample.Data;
using OcclusionGlitch.Cryptography.Sample.Infrastructure;
using OcclusionGlitch.Cryptography.Sample.Services;

// The "database" outlives every host below, the same way a real database outlives application restarts.
var store = new InMemoryUserStore();

// =====================================================================================================================
Section("1. Everyday use: register, log in, find and read users");
// =====================================================================================================================
using (var host = await StartHostAsync(store))
{
    var users = host.Services.GetRequiredService<UserService>();

    var alice = users.Register("alice@example.com", "correct horse battery staple");
    var bob = users.Register("Bob@Example.com", "Tr0ub4dor&3");

    Console.WriteLine("Stored row for Alice (no plain values are persisted):");
    Console.WriteLine($"  EmailCipher  = {Short(alice.EmailCipher)}");
    Console.WriteLine($"  EmailIndex   = {alice.EmailIndex}");
    Console.WriteLine($"  PasswordHash = {Short(alice.PasswordHash)}");

    Console.WriteLine();
    Console.WriteLine($"Login with the correct password:   {users.Login("alice@example.com", "correct horse battery staple")}");
    Console.WriteLine($"Login with a wrong password:       {users.Login("alice@example.com", "wrong")}");
    Console.WriteLine($"Login with an unknown e-mail:      {users.Login("nobody@example.com", "whatever")}");

    // The blind index is normalized, so the lookup ignores case and surrounding whitespace
    var found = users.FindByEmail("  BOB@example.COM ");
    Console.WriteLine($"Find \"  BOB@example.COM \":         {(found is null ? "not found" : users.ReadEmail(found))}");

    // The user ID is bound as associated data: a cipher copied into another row cannot be decrypted there
    var stolen = new UserRecord { Id = bob.Id, EmailCipher = alice.EmailCipher, EmailIndex = bob.EmailIndex, PasswordHash = bob.PasswordHash };
    try { users.ReadEmail(stolen); }
    catch (GlitchCryptException ex) { Console.WriteLine($"Alice's cipher in Bob's row:       rejected ({ex.Message})"); }

    PrintStatus(users);
}

// =====================================================================================================================
Section("2. Key rotation: switch to key version 2 without downtime");
// =====================================================================================================================
// Only configuration changes. Old data keeps working, because every package carries its strategy and key version.
// The previous blind index pair (strategy 2, pepper 1) stays in LegacyBlindIndexVersions until all indices are rotated.
var rotatedConfiguration = new Dictionary<string, string?>
{
    ["GlitchCrypt:TargetEncryptionKeyVersion"] = "2",
    ["GlitchCrypt:TargetPepperKeyVersion"] = "2",
    ["GlitchCrypt:LegacyBlindIndexVersions:0:StrategyId"] = "2",
    ["GlitchCrypt:LegacyBlindIndexVersions:0:PepperKeyVersion"] = "1",
};

using (var host = await StartHostAsync(store, rotatedConfiguration))
{
    var users = host.Services.GetRequiredService<UserService>();
    Console.WriteLine("Right after the switch every stored value is outdated, but still readable:");
    PrintStatus(users);

    Console.WriteLine();
    Console.WriteLine($"Alice logs in (legacy index + legacy hash): {users.Login("alice@example.com", "correct horse battery staple")}");
    Console.WriteLine("  -> her index and password hash were rotated during the login (logging in does not touch the encrypted e-mail)");
    PrintStatus(users);

    Console.WriteLine();
    Console.WriteLine($"Background job rotated {users.RotateStoredData()} record(s): e-mails re-encrypted and re-indexed");
    Console.WriteLine("  -> Bob's password hash stays outdated until he logs in (it needs his plain password)");
    PrintStatus(users);
}

// =====================================================================================================================
Section("3. Startup validation: a broken configuration stops the application");
// =====================================================================================================================
var brokenConfiguration = new Dictionary<string, string?>
{
    ["GlitchCrypt:TargetEncryptionStrategyId"] = "99", // does not exist
    ["GlitchCrypt:TargetPepperKeyVersion"] = "0",      // versions start at 1
};

try
{
    using var host = await StartHostAsync(store, brokenConfiguration);
    Console.WriteLine("Unexpected: the host started.");
}
catch (OptionsValidationException ex)
{
    Console.WriteLine("The host refused to start:");
    foreach (var failure in ex.Failures)
        Console.WriteLine($"  - {failure}");
}

// =====================================================================================================================
// Helpers
// =====================================================================================================================
static async Task<IHost> StartHostAsync(InMemoryUserStore store, Dictionary<string, string?>? configurationOverrides = null)
{
    var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { ContentRootPath = AppContext.BaseDirectory });
    if (configurationOverrides is not null)
        builder.Configuration.AddInMemoryCollection(configurationOverrides);
    // Keeps the demo output readable. A real application keeps the default logging: the host logs a failed start with details.
    builder.Logging.ClearProviders();

    // --- The library setup a real application needs: one line plus a key provider ---
    builder.Services
        .AddGlitchCryptography(builder.Configuration.GetSection("GlitchCrypt"))
        .AddKeyProvider<ConfigurationKeyProvider>();

    // --- Application services ---
    builder.Services.AddSingleton(store);
    builder.Services.AddSingleton<UserService>();

    var host = builder.Build();
    await host.StartAsync(); // runs ValidateOnStart: throws OptionsValidationException on invalid configuration
    return host;
}

static void PrintStatus(UserService users)
{
    var status = users.GetRotationStatus();
    Console.WriteLine($"Outdated values: e-mails {status.Emails}/{status.Total}, indices {status.EmailIndices}/{status.Total}, passwords {status.Passwords}/{status.Total}");
}

static void Section(string title)
{
    Console.WriteLine();
    Console.WriteLine(new string('=', 100));
    Console.WriteLine(title);
    Console.WriteLine(new string('=', 100));
}

static string Short(string value) => value.Length <= 40 ? value : value[..40] + "...";
