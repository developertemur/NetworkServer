using System.Diagnostics;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using NetworkServer.Models;

namespace NetworkServer.Services;

public sealed class NetworkInterfaceService
{
    private readonly ConfigurationService _configuration;
    private readonly ILogger<NetworkInterfaceService> _logger;
    private const string ProfilePrefix = "NetworkServer-";

    public NetworkInterfaceService(
        ConfigurationService configuration,
        ILogger<NetworkInterfaceService> logger)
    {
        _configuration = configuration;
        _logger = logger;
    }

    public async Task<IReadOnlyList<NetworkInterfaceViewModel>> GetInterfacesAsync(
        CancellationToken cancellationToken)
    {
        var root = await _configuration.ReadAsync(cancellationToken);
        var profiles = root["Interfaces"]?["Profiles"] as JsonObject;

        return NetworkInterface.GetAllNetworkInterfaces()
            .Select(networkInterface =>
            {
                var properties = networkInterface.GetIPProperties();
                var profileMode = profiles?[networkInterface.Name]?["Mode"]?.GetValue<string>();
                return new NetworkInterfaceViewModel(
                    networkInterface.Name,
                    networkInterface.Description,
                    networkInterface.NetworkInterfaceType.ToString(),
                    networkInterface.OperationalStatus.ToString(),
                    networkInterface.GetPhysicalAddress().ToString(),
                    networkInterface.Speed > 0
                        ? $"{networkInterface.Speed / 1_000_000} Mbit/s"
                        : "Noma'lum",
                    string.Join(", ", properties.UnicastAddresses
                        .Where(address => address.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        .Select(address => $"{address.Address}/{address.PrefixLength}")),
                    string.Join(", ", properties.UnicastAddresses
                        .Where(address => address.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                        .Select(address => $"{address.Address}/{address.PrefixLength}")),
                    string.Join(", ", properties.GatewayAddresses
                        .Select(gateway => gateway.Address.ToString())),
                    profileMode);
            })
            .OrderBy(networkInterface => networkInterface.Name, StringComparer.Ordinal)
            .ToArray();
    }

    public async Task SaveProfileAsync(InterfaceProfileInput input, CancellationToken cancellationToken)
    {
        var device = FindDevice(input.InterfaceName);
        if (device.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            throw new InvalidOperationException("Loopback interfeysini bu sahifadan sozlab bo'lmaydi.");

        var root = await _configuration.ReadAsync(cancellationToken);
        var interfaceSection = root["Interfaces"]?.AsObject().DeepClone().AsObject()
            ?? new JsonObject();
        if (interfaceSection["Profiles"] is not JsonObject profiles)
        {
            profiles = new JsonObject();
            interfaceSection["Profiles"] = profiles;
        }
        var previous = profiles[input.InterfaceName] as JsonObject;
        string mode = input.Mode.Trim().ToLowerInvariant();
        if (mode is not ("automatic" or "manual" or "pppoe"))
            throw new InvalidOperationException("Interfeys rejimi automatic, manual yoki pppoe bo'lishi kerak.");

        var profileName = GetProfileName(input.InterfaceName);
        var keyFile = BuildKeyFile(input, mode, profileName, previous);
        var profileNode = JsonSerializer.SerializeToNode(new StoredInterfaceProfile(
            mode,
            mode == "manual" ? input.Ipv4Address.Trim() : "",
            mode == "manual" ? input.PrefixLength : 0,
            mode == "manual" ? input.Gateway.Trim() : "",
            mode == "manual" ? input.DnsServers.Trim() : "",
            mode == "pppoe" ? input.PppoeUsername.Trim() : "",
            mode == "pppoe" ? keyFile.Password : ""))?.AsObject()
            ?? throw new InvalidOperationException("Interfeys konfiguratsiyasini tayyorlab bo'lmadi.");

        profiles[input.InterfaceName] = profileNode;
        interfaceSection["Backend"] = "NetworkManager";
        await _configuration.UpdateSectionAsync("Interfaces", interfaceSection, cancellationToken);

        try
        {
            await LoadAndActivateProfileAsync(
                input.InterfaceName,
                profileName,
                keyFile.Content,
                cancellationToken);
        }
        catch (Exception ex) when (ex is InvalidOperationException or PlatformNotSupportedException or
                                   IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException(
                "Sozlama config.json ga saqlandi, ammo NetworkManager'ga qo'llash muvaffaqiyatsiz tugadi: " + ex.Message,
                ex);
        }
    }

    public async Task SetDeviceStateAsync(
        string interfaceName,
        bool activate,
        CancellationToken cancellationToken)
    {
        var device = FindDevice(interfaceName);
        if (device.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            throw new InvalidOperationException("Loopback interfeysini bu sahifadan boshqarib bo'lmaydi.");

        await RunNmcliAsync(
            ["device", activate ? "connect" : "disconnect", interfaceName],
            cancellationToken);
        _logger.LogInformation(
            "NetworkManager interface {InterfaceName} {Action} requested from the dashboard.",
            interfaceName,
            activate ? "activation" : "deactivation");
    }

    private static NetworkInterface FindDevice(string interfaceName)
    {
        if (string.IsNullOrWhiteSpace(interfaceName) ||
            interfaceName.Any(character => char.IsControl(character)))
            throw new InvalidOperationException("Interfeys nomi noto'g'ri.");

        return NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(item => item.Name.Equals(interfaceName, StringComparison.Ordinal))
            ?? throw new InvalidOperationException($"'{interfaceName}' tarmoq interfeysi topilmadi.");
    }

    private static string GetProfileName(string interfaceName)
    {
        var safeName = new string(interfaceName
            .Select(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_' ? character : '-')
            .ToArray());
        return ProfilePrefix + safeName;
    }

    private static KeyFileData BuildKeyFile(
        InterfaceProfileInput input,
        string mode,
        string profileName,
        JsonObject? previousProfile)
    {
        string password = input.PppoePassword;
        var lines = new List<string>
        {
            "[connection]",
            $"id={EscapeKeyFile(profileName)}",
            $"uuid={CreateStableUuid(input.InterfaceName)}",
            $"type={(mode == "pppoe" ? "pppoe" : "802-3-ethernet")}",
            $"interface-name={EscapeKeyFile(input.InterfaceName)}",
            "autoconnect=true",
            "",
            "[ipv4]"
        };

        if (mode == "manual")
        {
            if (!IPAddress.TryParse(input.Ipv4Address, out var address) ||
                address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                throw new InvalidOperationException("Manual rejimda yaroqli IPv4 manzil kiriting.");
            if (input.PrefixLength is < 1 or > 32)
                throw new InvalidOperationException("IPv4 prefix 1 dan 32 gacha bo'lishi kerak.");
            if (!string.IsNullOrWhiteSpace(input.Gateway) &&
                (!IPAddress.TryParse(input.Gateway, out var gateway) ||
                 gateway.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork))
                throw new InvalidOperationException("Gateway yaroqli IPv4 manzil bo'lishi kerak.");

            var dnsServers = ParseDnsServers(input.DnsServers);
            lines.Add("method=manual");
            lines.Add($"address1={address}/{input.PrefixLength}{(string.IsNullOrWhiteSpace(input.Gateway) ? "" : "," + input.Gateway.Trim())}");
            if (dnsServers.Count > 0)
                lines.Add($"dns={string.Join(';', dnsServers)}");
            lines.Add("ignore-auto-dns=true");
        }
        else
        {
            lines.Add("method=auto");
        }

        lines.Add("");
        lines.Add("[ipv6]");
        lines.Add("method=auto");

        if (mode == "pppoe")
        {
            var username = input.PppoeUsername.Trim();
            if (string.IsNullOrWhiteSpace(username) || username.Length > 128 || username.Any(char.IsControl))
                throw new InvalidOperationException("PPPoE foydalanuvchi nomini kiriting.");
            if (string.IsNullOrEmpty(password) &&
                previousProfile?["PppoePassword"]?.GetValue<string>() is { Length: > 0 } savedPassword)
                password = savedPassword;
            if (string.IsNullOrEmpty(password) || password.Length > 256 || password.Any(char.IsControl))
                throw new InvalidOperationException("PPPoE parolini kiriting.");

            lines.Add("");
            lines.Add("[pppoe]");
            lines.Add($"username={EscapeKeyFile(username)}");
            lines.Add($"password={EscapeKeyFile(password)}");
            lines.Add("password-flags=0");
        }

        return new KeyFileData(string.Join(Environment.NewLine, lines) + Environment.NewLine, password);
    }

    private static List<IPAddress> ParseDnsServers(string dnsText)
    {
        var servers = new List<IPAddress>();
        foreach (var value in dnsText.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!IPAddress.TryParse(value, out var address) ||
                address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                throw new InvalidOperationException($"DNS server yaroqli IPv4 manzil bo'lishi kerak: {value}");
            servers.Add(address);
        }

        if (servers.Count > 4)
            throw new InvalidOperationException("Ko'pi bilan 4 ta DNS server ko'rsatish mumkin.");
        return servers;
    }

    private async Task LoadAndActivateProfileAsync(
        string interfaceName,
        string profileName,
        string content,
        CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("NetworkManager interfeys sozlamalari faqat Linux'da qo'llanadi.");

        string temporaryFile = Path.Combine(Path.GetTempPath(), $"networkserver-{Guid.NewGuid():N}.nmconnection");
        try
        {
            var fileOptions = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None
            };
            if (OperatingSystem.IsLinux())
                fileOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

            await using (var stream = new FileStream(temporaryFile, fileOptions))
            await using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
            {
                await writer.WriteAsync(content.AsMemory(), cancellationToken);
                await writer.FlushAsync(cancellationToken);
            }

            await RunNmcliAsync(["connection", "load", temporaryFile], cancellationToken);
            await RunNmcliAsync(["connection", "up", "id", profileName, "ifname", interfaceName], cancellationToken);
        }
        finally
        {
            if (File.Exists(temporaryFile))
                File.Delete(temporaryFile);
        }
    }

    private static async Task RunNmcliAsync(IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("NetworkManager interfeys boshqaruvi faqat Linux'da mavjud.");

        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "nmcli",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };

        foreach (var argument in arguments)
            process.StartInfo.ArgumentList.Add(argument);

        try
        {
            process.Start();
        }
        catch (Win32Exception ex)
        {
            throw new InvalidOperationException("NetworkManager CLI (`nmcli`) topilmadi.", ex);
        }

        var standardOutput = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var standardError = process.StandardError.ReadToEndAsync(cancellationToken);
        try
        {
            await process.WaitForExitAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
            throw;
        }
        var output = await standardOutput;
        var error = await standardError;
        if (process.ExitCode != 0)
            throw new InvalidOperationException(
                $"nmcli {string.Join(' ', arguments.Take(2))} muvaffaqiyatsiz tugadi: {error.Trim()} {output.Trim()}".Trim());
    }

    private static string CreateStableUuid(string interfaceName)
    {
        var hash = MD5.HashData(Encoding.UTF8.GetBytes("NetworkServer/" + interfaceName));
        return new Guid(hash).ToString();
    }

    private static string EscapeKeyFile(string value)
    {
        var escaped = new StringBuilder(value.Length);
        for (var index = 0; index < value.Length; index++)
        {
            var character = value[index];
            if (character == '\\')
                escaped.Append("\\\\");
            else if (character == '\n')
                escaped.Append("\\n");
            else if (character == '\r')
                escaped.Append("\\r");
            else if (character == '\t')
                escaped.Append("\\t");
            else if (character == ' ' && (index == 0 || index == value.Length - 1))
                escaped.Append("\\s");
            else
                escaped.Append(character);
        }
        return escaped.ToString();
    }

    private sealed record KeyFileData(string Content, string Password);
    private sealed record StoredInterfaceProfile(
        string Mode,
        string Ipv4Address,
        int PrefixLength,
        string Gateway,
        string DnsServers,
        string PppoeUsername,
        string PppoePassword);
}
