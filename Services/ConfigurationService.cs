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

    public string BackupFilePath => _filePath + ".bak";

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

    public async Task UpdateSectionAsync(
        string sectionName,
        JsonObject section,
        CancellationToken cancellationToken = default) =>
        await UpdateSectionsAsync(new Dictionary<string, JsonObject> { [sectionName] = section }, cancellationToken);

    public async Task UpdateSectionsAsync(
        IReadOnlyDictionary<string, JsonObject> sections,
        CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            JsonObject root = new();
            if (File.Exists(_filePath))
            {
                await using var stream = File.OpenRead(_filePath);
                root = await JsonNode.ParseAsync(stream, cancellationToken: cancellationToken) as JsonObject
                    ?? new JsonObject();
            }

            foreach (var (sectionName, section) in sections)
                root[sectionName] = section.DeepClone();

            foreach (var (sectionName, section) in sections)
                ValidateSection(root, sectionName, section);

            await WriteAsync(root, cancellationToken);
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task RestoreBackupAsync(CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            var backupPath = BackupFilePath;
            if (!File.Exists(backupPath))
                throw new FileNotFoundException("config.json zaxira nusxasi topilmadi.", backupPath);

            var json = await File.ReadAllTextAsync(backupPath, cancellationToken);
            _ = JsonNode.Parse(json) as JsonObject
                ?? throw new InvalidDataException("Zaxira config.json JSON obyekt emas.");

            var tempPath = _filePath + ".tmp";
            await WritePrivateFileAsync(tempPath, json, cancellationToken);
            File.Move(tempPath, _filePath, true);
            ConfigurationFileSecurity.RestrictToOwner(_filePath);
        }
        finally
        {
            _lock.Release();
        }
    }

    private static void ValidateSection(JsonObject root, string sectionName, JsonObject section)
    {
        if (sectionName == "Gateway")
        {
            var options = section.Deserialize<GatewayOptions>()
                ?? throw new InvalidDataException("Gateway sozlamalari JSON obyekt bo'lishi kerak.");
            GatewayServer.ValidateOptions(options);
        }
        else if (sectionName == "Dns")
        {
            var upstream = section["UpstreamDns"]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(upstream) ||
                !System.Net.IPAddress.TryParse(upstream, out var upstreamIp) ||
                upstreamIp.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                throw new InvalidDataException("Dns:UpstreamDns yaroqli IPv4 manzil bo'lishi kerak.");
            if (section["CacheEnabled"] is not JsonValue cacheEnabled ||
                !cacheEnabled.TryGetValue<bool>(out _) ||
                section["MaximumCacheEntries"] is not JsonValue maxEntries ||
                !maxEntries.TryGetValue<int>(out int maximum) ||
                maximum is < 1 or > 100_000)
                throw new InvalidDataException("DNS cache sozlamalari noto'g'ri.");

            if (section["Records"] is JsonObject records)
            {
                foreach (var record in records)
                {
                    if (!IsValidDnsName(record.Key) ||
                        record.Value is not JsonValue value ||
                        !value.TryGetValue<string>(out var ipText) ||
                        !System.Net.IPAddress.TryParse(ipText, out var ip) ||
                        ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                        throw new InvalidDataException($"DNS yozuvi noto'g'ri: {record.Key}.");
                }
            }
        }
        else if (sectionName == "ReverseProxy")
        {
            if (section["Routes"] is not JsonObject routes || routes.Count == 0 ||
                section["Clusters"] is not JsonObject clusters)
                throw new InvalidDataException("ReverseProxy routes va clusters bo'sh bo'lmagan JSON obyekt bo'lishi kerak.");

            foreach (var route in routes)
            {
                var clusterId = route.Value?["ClusterId"]?.GetValue<string>();
                var hosts = route.Value?["Match"]?["Hosts"] as JsonArray;
                if (string.IsNullOrWhiteSpace(clusterId) || hosts is null || hosts.Count == 0 ||
                    !clusters.TryGetPropertyValue(clusterId, out var cluster) ||
                    cluster?["Destinations"] is not JsonObject destinations || destinations.Count == 0)
                    throw new InvalidDataException($"Reverse proxy route '{route.Key}' noto'g'ri cluster/host mappingga ega.");

                foreach (var destination in destinations)
                {
                    var addressText = destination.Value?["Address"]?.GetValue<string>();
                    if (!Uri.TryCreate(addressText, UriKind.Absolute, out var address) ||
                        address.Scheme is not ("http" or "https"))
                        throw new InvalidDataException($"Reverse proxy destination '{destination.Key}' URL noto'g'ri.");
                }
            }
        }
        else if (sectionName == "Dhcp")
        {
            if (section["LeaseSeconds"] is not JsonValue leaseValue ||
                !leaseValue.TryGetValue<int>(out int leaseSeconds) ||
                leaseSeconds is < 60 or > 2_592_000)
                throw new InvalidDataException("Dhcp:LeaseSeconds 60 dan 2592000 gacha bo'lishi kerak.");
            if (section["LeaseFile"] is not JsonValue pathValue ||
                !pathValue.TryGetValue<string>(out var path) ||
                string.IsNullOrWhiteSpace(path) ||
                Path.IsPathRooted(path))
                throw new InvalidDataException("Dhcp:LeaseFile nisbiy path bo'lishi kerak.");
            if (section["Reservations"] is not JsonObject reservations)
                throw new InvalidDataException("Dhcp:Reservations JSON obyekt bo'lishi kerak.");
            else
            {
                var options = root["Gateway"]?.Deserialize<GatewayOptions>()
                    ?? throw new InvalidDataException("Gateway konfiguratsiyasi topilmadi.");
                var usedAddresses = new HashSet<string>(StringComparer.Ordinal);
                foreach (var reservation in reservations)
                {
                    if (reservation.Value is not JsonValue reservationValue ||
                        !reservationValue.TryGetValue<string>(out var ipText) ||
                        !System.Net.IPAddress.TryParse(ipText, out var ip) ||
                        ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                        !IsValidMac(reservation.Key) ||
                        ip.ToString() == options.Address ||
                        !IsInPool(ip, options) ||
                        !usedAddresses.Add(ip.ToString()))
                        throw new InvalidDataException($"DHCP reservation noto'g'ri: {reservation.Key}.");
                }

            }
        }
        else if (sectionName == "Interfaces")
        {
            if (section["Backend"]?.GetValue<string>() != "NetworkManager" ||
                section["Profiles"] is not JsonObject profiles)
                throw new InvalidDataException("Interfaces.Backend NetworkManager bo'lishi va Profiles JSON obyekt bo'lishi kerak.");

            foreach (var (interfaceName, value) in profiles)
            {
                if (string.IsNullOrWhiteSpace(interfaceName) ||
                    value is not JsonObject profile ||
                    profile["Mode"]?.GetValue<string>() is not ("automatic" or "manual" or "pppoe"))
                    throw new InvalidDataException($"Interfeys profili noto'g'ri: {interfaceName}.");

                var mode = profile["Mode"]!.GetValue<string>();
                if (mode == "manual" &&
                    (!System.Net.IPAddress.TryParse(profile["Ipv4Address"]?.GetValue<string>(), out var address) ||
                     address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                     profile["PrefixLength"] is not JsonValue prefixValue ||
                     !prefixValue.TryGetValue<int>(out int prefix) ||
                     prefix is < 1 or > 32))
                    throw new InvalidDataException($"Manual interfeys IPv4 sozlamasi noto'g'ri: {interfaceName}.");

                if (mode == "pppoe" &&
                    (string.IsNullOrWhiteSpace(profile["PppoeUsername"]?.GetValue<string>()) ||
                     string.IsNullOrEmpty(profile["PppoePassword"]?.GetValue<string>())))
                    throw new InvalidDataException($"PPPoE foydalanuvchi nomi yoki paroli yo'q: {interfaceName}.");
            }
        }
    }

    private static bool IsValidMac(string value)
    {
        var bytes = value.Split(':', '-');
        return bytes.Length == 6 &&
            bytes.All(part => part.Length == 2 && part.All(Uri.IsHexDigit));
    }

    private static bool IsValidDnsName(string name) =>
        name.Length is > 0 and <= 253 &&
        name.Split('.').All(label =>
            label.Length is > 0 and <= 63 &&
            label[0] != '-' && label[^1] != '-' &&
            label.All(character => char.IsAsciiLetterOrDigit(character) || character == '-'));

    private static bool IsInPool(System.Net.IPAddress address, GatewayOptions options)
    {
        var bytes = address.GetAddressBytes();
        var addressValue = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        var start = System.Net.IPAddress.Parse(options.PoolStart).GetAddressBytes();
        var end = System.Net.IPAddress.Parse(options.PoolEnd).GetAddressBytes();
        var startValue = ((uint)start[0] << 24) | ((uint)start[1] << 16) | ((uint)start[2] << 8) | start[3];
        var endValue = ((uint)end[0] << 24) | ((uint)end[1] << 16) | ((uint)end[2] << 8) | end[3];
        return addressValue >= startValue && addressValue <= endValue;
    }

    private async Task WriteAsync(JsonObject root, CancellationToken cancellationToken)
    {
        if (File.Exists(_filePath))
        {
            File.Copy(_filePath, BackupFilePath, true);
            ConfigurationFileSecurity.RestrictToOwner(BackupFilePath);
        }

        var tempPath = _filePath + ".tmp";
        var options = new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            Share = FileShare.None
        };
        if (OperatingSystem.IsLinux())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        await using (var temp = new FileStream(tempPath, options))
        {
            await JsonSerializer.SerializeAsync(
                temp,
                root,
                new JsonSerializerOptions { WriteIndented = true },
                cancellationToken);
            await temp.FlushAsync(cancellationToken);
        }

        File.Move(tempPath, _filePath, true);
        ConfigurationFileSecurity.RestrictToOwner(_filePath);
    }

    private static async Task WritePrivateFileAsync(
        string path,
        string content,
        CancellationToken cancellationToken)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            Share = FileShare.None
        };
        if (OperatingSystem.IsLinux())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        await using var stream = new FileStream(path, options);
        await using var writer = new StreamWriter(stream);
        await writer.WriteAsync(content.AsMemory(), cancellationToken);
    }
}
