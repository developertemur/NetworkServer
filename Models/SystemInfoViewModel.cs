namespace NetworkServer.Models;

public sealed record SystemInfoViewModel(
    string MachineName,
    string OperatingSystem,
    string OsArchitecture,
    string ProcessArchitecture,
    string Framework,
    int LogicalProcessorCount,
    TimeSpan SystemUptime,
    TimeSpan ApplicationUptime,
    long ProcessMemoryBytes);
