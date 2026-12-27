using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace NetworkServer.Services;

public sealed class RollingFileLoggerProvider : ILoggerProvider
{
    private readonly string _directory;
    private readonly int _retentionDays;
    private readonly object _writeLock = new();
    private readonly ConcurrentDictionary<string, FileLogger> _loggers = new();

    public RollingFileLoggerProvider(string directory, int retentionDays)
    {
        if (retentionDays is < 1 or > 365)
            throw new InvalidOperationException("Logging:RetentionDays 1 dan 365 gacha bo'lishi kerak.");

        _directory = directory;
        _retentionDays = retentionDays;
        Directory.CreateDirectory(_directory);
        RemoveExpiredFiles();
    }

    public ILogger CreateLogger(string categoryName) =>
        _loggers.GetOrAdd(categoryName, category => new FileLogger(category, Write));

    private void Write(LogLevel level, string category, string message, Exception? exception)
    {
        var now = DateTimeOffset.Now;
        var path = Path.Combine(_directory, $"networkserver-{now:yyyyMMdd}.log");
        var text = $"{now:O} [{level}] {category}: {message}";
        if (exception != null)
            text += Environment.NewLine + exception;

        lock (_writeLock)
        {
            File.AppendAllText(path, text + Environment.NewLine);
        }
    }

    private void RemoveExpiredFiles()
    {
        var cutoff = DateTime.UtcNow.Date.AddDays(-_retentionDays);
        foreach (var path in Directory.EnumerateFiles(_directory, "networkserver-*.log"))
        {
            if (File.GetLastWriteTimeUtc(path) < cutoff)
                File.Delete(path);
        }
    }

    public void Dispose()
    {
        _loggers.Clear();
    }

    private sealed class FileLogger : ILogger
    {
        private readonly string _category;
        private readonly Action<LogLevel, string, string, Exception?> _write;

        public FileLogger(string category, Action<LogLevel, string, string, Exception?> write)
        {
            _category = category;
            _write = write;
        }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
                _write(logLevel, _category, formatter(state, exception), exception);
        }
    }
}
