using Microsoft.AspNetCore.Mvc;
using NetworkServer.Services;
using NetworkServer.Models;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Authorization;

namespace NetworkServer.Controllers;

[Authorize]
public class HomeController : Controller
{
    private readonly DnsServer _dns;
    private readonly DhcpServer _dhcp;
    private readonly GatewayServer _gateway;
    private readonly PcapLoggerService _pcapLogger;
    private readonly ConfigurationService _configurationService;
    private readonly RealtimeLogService _realtimeLogs;
    private readonly DiagnosticsService _diagnostics;
    private readonly NetworkInterfaceService _networkInterfaces;

    public HomeController(
        DnsServer dns,
        DhcpServer dhcp,
        GatewayServer gateway,
        PcapLoggerService pcapLogger,
        ConfigurationService configurationService,
        RealtimeLogService realtimeLogs,
        DiagnosticsService diagnostics,
        NetworkInterfaceService networkInterfaces)
    {
        _dns = dns;
        _dhcp = dhcp;
        _gateway = gateway;
        _pcapLogger = pcapLogger;
        _configurationService = configurationService;
        _realtimeLogs = realtimeLogs;
        _diagnostics = diagnostics;
        _networkInterfaces = networkInterfaces;
    }

    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        ViewBag.DnsRecords = _dns.GetRecords();
        ViewBag.DhcpLeases = _dhcp.GetLeases();
        ViewBag.Gateway = await _gateway.GetStatusAsync(cancellationToken);
        using (var process = Process.GetCurrentProcess())
        {
            ViewBag.SystemInfo = new SystemInfoViewModel(
                Environment.MachineName,
                RuntimeInformation.OSDescription,
                RuntimeInformation.OSArchitecture.ToString(),
                RuntimeInformation.ProcessArchitecture.ToString(),
                RuntimeInformation.FrameworkDescription,
                Environment.ProcessorCount,
                TimeSpan.FromMilliseconds(Environment.TickCount64),
                DateTime.Now - process.StartTime,
                process.WorkingSet64);
        }
        return View();
    }

    [HttpGet]
    public async Task<IActionResult> Gateway(CancellationToken cancellationToken)
    {
        ViewBag.DhcpLeases = _dhcp.GetLeases();
        ViewBag.Gateway = await _gateway.GetStatusAsync(cancellationToken);
        ViewBag.NetworkInterfaces = NetworkInterface.GetAllNetworkInterfaces()
            .Select(interfaceInfo => interfaceInfo.Name)
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var root = await _configurationService.ReadAsync(cancellationToken);
        ViewBag.Config = root;
        ViewBag.DhcpReservationsText = string.Join(
            Environment.NewLine,
            _dhcp.GetReservations().Select(reservation =>
                $"{string.Join(':', Enumerable.Range(0, reservation.Key.Length / 2).Select(index => reservation.Key.Substring(index * 2, 2)))}={reservation.Value}"));
        return View();
    }

    [HttpGet]
    public async Task<IActionResult> Dns(CancellationToken cancellationToken)
    {
        ViewBag.DnsRecords = _dns.GetRecords();
        var root = await _configurationService.ReadAsync(cancellationToken);
        ViewBag.Config = root;
        return View();
    }

    [HttpGet]
    public async Task<IActionResult> Nat(CancellationToken cancellationToken)
    {
        ViewBag.Gateway = await _gateway.GetStatusAsync(cancellationToken);
        ViewBag.NetworkInterfaces = NetworkInterface.GetAllNetworkInterfaces()
            .Select(interfaceInfo => interfaceInfo.Name)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        var root = await _configurationService.ReadAsync(cancellationToken);
        ViewBag.Config = root;
        return View();
    }

    [HttpGet]
    public async Task<IActionResult> ReverseProxy(CancellationToken cancellationToken)
    {
        var root = await _configurationService.ReadAsync(cancellationToken);
        ViewBag.Config = root;
        return View();
    }

    [HttpGet]
    public IActionResult Logs()
    {
        return View();
    }

    [HttpGet]
    public async Task<IActionResult> Diagnostics(CancellationToken cancellationToken)
    {
        ViewBag.Checks = await _diagnostics.GetChecksAsync(cancellationToken);
        return View();
    }

    [HttpGet]
    public async Task<IActionResult> Interfaces(
        string? interfaceName,
        CancellationToken cancellationToken)
    {
        var interfaces = await _networkInterfaces.GetInterfacesAsync(cancellationToken);
        var selected = interfaces.FirstOrDefault(item =>
            item.Name.Equals(interfaceName, StringComparison.Ordinal)) ??
            (string.IsNullOrEmpty(interfaceName)
                ? interfaces.FirstOrDefault(item => item.Type != NetworkInterfaceType.Loopback.ToString())
                : null);
        var profile = new InterfaceProfileInput
        {
            InterfaceName = selected?.Name ?? "",
            Mode = "automatic"
        };

        if (selected is not null)
        {
            var root = await _configurationService.ReadAsync(cancellationToken);
            if (root["Interfaces"]?["Profiles"]?[selected.Name] is JsonObject saved)
            {
                profile.Mode = saved["Mode"]?.GetValue<string>() ?? "automatic";
                profile.Ipv4Address = saved["Ipv4Address"]?.GetValue<string>() ?? "";
                profile.PrefixLength = saved["PrefixLength"]?.GetValue<int>() ?? 24;
                profile.Gateway = saved["Gateway"]?.GetValue<string>() ?? "";
                profile.DnsServers = saved["DnsServers"]?.GetValue<string>() ?? "";
                profile.PppoeUsername = saved["PppoeUsername"]?.GetValue<string>() ?? "";
            }
        }

        return View(new InterfacesPageViewModel(interfaces, profile, OperatingSystem.IsLinux()));
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SaveInterfaceProfile(
        InterfaceProfileInput profile,
        CancellationToken cancellationToken)
    {
        try
        {
            await _networkInterfaces.SaveProfileAsync(profile, cancellationToken);
            TempData["Success"] = $"'{profile.InterfaceName}' interfeys sozlamasi saqlandi va qo'llandi.";
        }
        catch (Exception ex) when (ex is InvalidOperationException or PlatformNotSupportedException or
                                   IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            TempData["Error"] = ex.Message;
        }

        return RedirectToAction(nameof(Interfaces), new { interfaceName = profile.InterfaceName });
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SetInterfaceState(
        string interfaceName,
        bool activate,
        CancellationToken cancellationToken)
    {
        try
        {
            await _networkInterfaces.SetDeviceStateAsync(interfaceName, activate, cancellationToken);
            TempData["Success"] = $"'{interfaceName}' interfeys {(activate ? "yoqildi" : "o'chirildi")}.";
        }
        catch (Exception ex) when (ex is InvalidOperationException or PlatformNotSupportedException or
                                   IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            TempData["Error"] = ex.Message;
        }

        return RedirectToAction(nameof(Interfaces), new { interfaceName });
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> RestoreConfigBackup(CancellationToken cancellationToken)
    {
        try
        {
            await _configurationService.RestoreBackupAsync(cancellationToken);
            TempData["Success"] = "Zaxira tiklandi. Barcha xizmatlarga qo'llanishi uchun ilovani qayta ishga tushiring.";
        }
        catch (Exception ex)
        {
            TempData["Error"] = ex.Message;
        }

        return RedirectToAction(nameof(Diagnostics));
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SaveGateway(
        GatewayOptions options,
        bool applyNetworkSettings,
        string? reservationsText,
        CancellationToken cancellationToken)
    {
        var previousOptions = _gateway.Options.Copy();
        string previousReservations = string.Join(
            Environment.NewLine,
            _dhcp.GetReservations().Select(reservation =>
                $"{string.Join(':', Enumerable.Range(0, reservation.Key.Length / 2).Select(index => reservation.Key.Substring(index * 2, 2)))}={reservation.Value}"));
        try
        {
            GatewayServer.ValidateOptions(options);
            _gateway.UpdateOptions(options);
            _dhcp.UpdateOptions(options);
            if (reservationsText is not null)
                await _dhcp.UpdateReservationsAsync(reservationsText, cancellationToken);
            bool networkSettingsChanged = applyNetworkSettings ||
                options.ConfigureLinuxNetworking || options.EnableIpForwarding || options.EnableNat ||
                previousOptions.ConfigureLinuxNetworking || previousOptions.EnableIpForwarding || previousOptions.EnableNat;
            if (networkSettingsChanged)
                await _gateway.ConfigureAsync(cancellationToken, force: true, previousOptions);
            var updates = new Dictionary<string, JsonObject>
            {
                ["Gateway"] = JsonSerializer.SerializeToNode(options)?.AsObject() ?? new JsonObject()
            };
            if (reservationsText is not null)
            {
                var root = await _configurationService.ReadAsync(cancellationToken);
                var dhcpSection = root["Dhcp"]?.AsObject().DeepClone().AsObject() ?? new JsonObject();
                var reservationSection = new JsonObject();
                foreach (var reservation in _dhcp.GetReservations())
                {
                    var displayMac = string.Join(':', Enumerable.Range(0, reservation.Key.Length / 2)
                        .Select(index => reservation.Key.Substring(index * 2, 2)));
                    reservationSection[displayMac] = reservation.Value.ToString();
                }
                dhcpSection["Reservations"] = reservationSection;
                updates["Dhcp"] = dhcpSection;
            }

            await _configurationService.UpdateSectionsAsync(updates, cancellationToken);
            TempData["Success"] = "Gateway, DHCP va NAT sozlamalari saqlandi.";
        }
        catch (Exception ex)
        {
            _gateway.UpdateOptions(previousOptions);
            _dhcp.UpdateOptions(previousOptions);
            if (reservationsText is not null)
                await _dhcp.UpdateReservationsAsync(previousReservations, cancellationToken);
            TempData["Error"] = ex.Message;
        }

        return RedirectToAction(nameof(Gateway));
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SaveDns(
        string upstreamDns,
        string recordsText,
        CancellationToken cancellationToken)
    {
        try
        {
            if (!IPAddress.TryParse(upstreamDns, out var upstreamAddress) ||
                upstreamAddress.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                throw new InvalidOperationException("Upstream DNS IPv4 manzil bo'lishi kerak.");

            var records = new Dictionary<string, IPAddress>(StringComparer.OrdinalIgnoreCase);
            foreach (var line in (recordsText ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var separator = line.IndexOf('=');
                if (separator <= 0)
                    throw new InvalidOperationException($"Noto'g'ri DNS qatori: '{line}'. Format: domain=ip");

                var domain = line[..separator].Trim().TrimEnd('.');
                var ipText = line[(separator + 1)..].Trim();
                if (!IPAddress.TryParse(ipText, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                    throw new InvalidOperationException($"Noto'g'ri IPv4 manzil: '{ipText}'");
                records[domain] = ip;
            }

            _dns.ReplaceRecords(records);

            var recordNode = new JsonObject();
            foreach (var record in records)
                recordNode[record.Key] = record.Value.ToString();

            var root = await _configurationService.ReadAsync(cancellationToken);
            var dnsSection = root["Dns"]?.AsObject().DeepClone().AsObject() ?? new JsonObject();
            dnsSection["UpstreamDns"] = upstreamDns.Trim();
            dnsSection["Records"] = recordNode;
            await _configurationService.UpdateSectionAsync("Dns", dnsSection, cancellationToken);
            _dns.SetUpstreamDns(upstreamAddress.ToString());
            _dns.ReplaceRecords(records);
            TempData["Success"] = "DNS sozlamalari saqlandi.";
        }
        catch (Exception ex)
        {
            TempData["Error"] = ex.Message;
        }

        return RedirectToAction(nameof(Dns));
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SaveReverseProxy(
        string reverseProxyJson,
        CancellationToken cancellationToken)
    {
        try
        {
            var reverseProxy = JsonNode.Parse(reverseProxyJson ?? "") as JsonObject
                ?? throw new InvalidOperationException("Reverse Proxy JSON to'g'ri JSON obyekt bo'lishi kerak.");
            await _configurationService.UpdateSectionAsync("ReverseProxy", reverseProxy, cancellationToken);
            TempData["Success"] = "Reverse proxy saqlandi. O'zgarishlar uchun ilovani qayta ishga tushiring.";
        }
        catch (Exception ex)
        {
            TempData["Error"] = ex.Message;
        }

        return RedirectToAction(nameof(ReverseProxy));
    }

    [HttpGet]
    public async Task LogStream(CancellationToken cancellationToken)
    {
        Response.Headers.CacheControl = "no-cache";
        Response.Headers["X-Accel-Buffering"] = "no";
        Response.ContentType = "text/event-stream";

        foreach (var entry in _realtimeLogs.GetHistory())
        {
            await WriteLogEventAsync(entry, cancellationToken);
        }

        var reader = _realtimeLogs.Subscribe(cancellationToken);
        await foreach (var entry in reader.ReadAllAsync(cancellationToken))
        {
            await WriteLogEventAsync(entry, cancellationToken);
        }
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult ClearLogs()
    {
        _realtimeLogs.Clear();
        return RedirectToAction(nameof(Logs));
    }

    private async Task WriteLogEventAsync(LogEntry entry, CancellationToken cancellationToken)
    {
        var json = JsonSerializer.Serialize(entry);
        await Response.WriteAsync($"data: {json}\n\n", cancellationToken);
        await Response.Body.FlushAsync(cancellationToken);
    }

    [HttpGet]
    public IActionResult PcapLogger()
    {
        return PcapLoggerView();
    }

    [HttpGet]
    public IActionResult OpenPcapLogger(string fileName)
    {
        var view = PcapLoggerView();
        try
        {
            ViewBag.SelectedFileName = fileName;
            ViewBag.Packets = _pcapLogger.ReadCapture(fileName);
        }
        catch (Exception ex)
        {
            ViewBag.LastError = ex.Message;
        }

        return view;
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult StartPcapLogger()
    {
        _pcapLogger.StartCapture();
        return RedirectToAction(nameof(PcapLogger));
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult StopPcapLogger()
    {
        _pcapLogger.StopCapture();
        return RedirectToAction(nameof(PcapLogger));
    }

    private IActionResult PcapLoggerView()
    {
        ViewBag.IsRunning = _pcapLogger.IsRunning;
        ViewBag.CurrentFilePath = _pcapLogger.CurrentFilePath;
        ViewBag.LastError = _pcapLogger.LastError;
        ViewBag.CaptureFiles = _pcapLogger.GetCaptureFiles();
        ViewBag.SelectedFileName = null;
        ViewBag.Packets = Array.Empty<PcapPacketRow>();
        return View("PcapLogger");
    }
}
