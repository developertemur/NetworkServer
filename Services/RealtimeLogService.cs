using System.Collections.Concurrent;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;

namespace NetworkServer.Services;

public sealed record LogEntry(
    DateTimeOffset Timestamp,
    LogLevel Level,
    string Category,
    string Message);

public sealed class RealtimeLogService : ILoggerProvider
{
    private readonly object _lock = new();
    private readonly ConcurrentDictionary<Guid, Channel<LogEntry>> _subscribers = new();
    private readonly Queue<LogEntry> _history = new();
    private const int HistoryLimit = 500;

    public ILogger CreateLogger(string categoryName) => new RealtimeLogger(categoryName, this);

    public IReadOnlyList<LogEntry> GetHistory()
    {
        lock (_lock)
            return _history.ToArray();
    }

    public void Clear()
    {
        lock (_lock)
            _history.Clear();
    }

    public ChannelReader<LogEntry> Subscribe(CancellationToken cancellationToken)
    {
        var channel = Channel.CreateUnbounded<LogEntry>(
            new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
        var id = Guid.NewGuid();
        _subscribers[id] = channel;
        cancellationToken.Register(() =>
        {
            channel.Writer.TryComplete();
            _subscribers.TryRemove(id, out _);
        });
        return channel.Reader;
    }

    internal void Write(LogEntry entry)
    {
        lock (_lock)
        {
            _history.Enqueue(entry);
            while (_history.Count > HistoryLimit)
                _history.Dequeue();
        }

        foreach (var subscriber in _subscribers.Values)
            subscriber.Writer.TryWrite(entry);
    }

    public void Dispose()
    {
        foreach (var subscriber in _subscribers.Values)
            subscriber.Writer.TryComplete();
        _subscribers.Clear();
    }

    private sealed class RealtimeLogger : ILogger
    {
        private readonly string _categoryName;
        private readonly RealtimeLogService _service;

        public RealtimeLogger(string categoryName, RealtimeLogService service)
        {
            _categoryName = categoryName;
            _service = service;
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
            if (!IsEnabled(logLevel))
                return;

            var message = formatter(state, exception);
            if (exception != null)
                message += Environment.NewLine + exception;

            _service.Write(new LogEntry(
                DateTimeOffset.Now,
                logLevel,
                _categoryName,
                message));
        }
    }
}
