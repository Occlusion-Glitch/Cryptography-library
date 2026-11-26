using Microsoft.Extensions.Logging;

namespace OcclusionGlitch.Cryptography.Tests.Common;

/// <summary>
/// <see cref="ILogger{TCategoryName}"/> that records every entry, so tests can assert what was logged.
/// </summary>
internal sealed class TestLogger<T> : ILogger<T>
{
    // === PROPERTIES === /* */
    public List<(LogLevel Level, string Message, Exception? Exception)> Entries { get; } = [];
    /* */

    // === ILogger === /* */
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        => Entries.Add((logLevel, formatter(state, exception), exception));
    /* */
}
