using System.Text.Json;
using System.Text.Json.Nodes;

namespace NetworkServer.Services;

public sealed class ConfigurationService
{
    private readonly string _filePath;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public ConfigurationService(IWebHostEnvironment environment)
    {
        _filePath = Path.Combine(environment.ContentRootPath, "config.json");
    }

    public async Task<JsonObject> ReadAsync(CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            if (!File.Exists(_filePath))
                return new JsonObject();

            await using var stream = File.OpenRead(_filePath);
            return await JsonNode.ParseAsync(stream, cancellationToken: cancellationToken) as JsonObject
                ?? new JsonObject();
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task UpdateSectionAsync(string sectionName, JsonObject section, CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            JsonObject root = new();
            if (File.Exists(_filePath))
            {
                await using var stream = File.OpenRead(_filePath);
                root = await JsonNode.ParseAsync(stream, cancellationToken: cancellationToken) as JsonObject ?? new JsonObject();
            }

            root[sectionName] = section.DeepClone();
            await WriteAsync(root, cancellationToken);
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task WriteAsync(JsonObject root, CancellationToken cancellationToken)
    {
        await using var temp = new FileStream(
            _filePath + ".tmp",
            FileMode.Create,
            FileAccess.Write,
            FileShare.None);

        await JsonSerializer.SerializeAsync(
            temp,
            root,
            new JsonSerializerOptions { WriteIndented = true },
            cancellationToken);
        await temp.FlushAsync(cancellationToken);
        temp.Close();

        File.Move(_filePath + ".tmp", _filePath, true);
    }
}
