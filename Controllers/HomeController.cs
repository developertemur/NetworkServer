using Microsoft.AspNetCore.Mvc;
using NetworkServer.Services;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace NetworkServer.Controllers;

public class HomeController : Controller
{
    private readonly DnsServer _dns;
    private readonly DhcpServer _dhcp;
    private readonly GatewayServer _gateway;
    private readonly PcapLoggerService _pcapLogger;
    private readonly ConfigurationService _configurationService;
    private readonly RealtimeLogService _realtimeLogs;

    public HomeController(
        DnsServer dns,
        DhcpServer dhcp,
        GatewayServer gateway,
        PcapLoggerService pcapLogger,
        ConfigurationService configurationService,
        RealtimeLogService realtimeLogs)
    {
        _dns = dns;
        _dhcp = dhcp;
        _gateway = gateway;
        _pcapLogger = pcapLogger;
        _configurationService = configurationService;
        _realtimeLogs = realtimeLogs;
    }

    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        ViewBag.DnsRecords = _dns.GetRecords();
        ViewBag.DhcpLeases = _dhcp.GetLeases();
        ViewBag.Gateway = await _gateway.GetStatusAsync(cancellationToken);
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

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SaveGateway(
        GatewayOptions options,
        bool applyNetworkSettings,
        CancellationToken cancellationToken)
    {
        var previousOptions = _gateway.Options.Copy();
        try
        {
            _gateway.UpdateOptions(options);
            _dhcp.UpdateOptions(options);
            await _gateway.ConfigureAsync(cancellationToken, applyNetworkSettings);
            await _configurationService.UpdateSectionAsync(
                "Gateway",
                JsonSerializer.SerializeToNode(options)?.AsObject() ?? new JsonObject(),
                cancellationToken);
            TempData["Success"] = "Gateway, DHCP va NAT sozlamalari saqlandi.";
        }
        catch (Exception ex)
        {
            _gateway.UpdateOptions(previousOptions);
            _dhcp.UpdateOptions(previousOptions);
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
            _dns.SetUpstreamDns(upstreamDns);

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

            var dnsSection = new JsonObject
            {
                ["UpstreamDns"] = upstreamDns.Trim(),
                ["Records"] = recordNode
            };
            await _configurationService.UpdateSectionAsync("Dns", dnsSection, cancellationToken);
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
