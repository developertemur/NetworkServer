using Microsoft.AspNetCore.Mvc;
using NetworkServer.Services;

namespace NetworkServer.Controllers;

public class HomeController : Controller
{
    private readonly DnsServer _dns;
    private readonly DhcpServer _dhcp;
    private readonly GatewayServer _gateway;
    private readonly PcapLoggerService _pcapLogger;

    public HomeController(
        DnsServer dns,
        DhcpServer dhcp,
        GatewayServer gateway,
        PcapLoggerService pcapLogger)
    {
        _dns = dns;
        _dhcp = dhcp;
        _gateway = gateway;
        _pcapLogger = pcapLogger;
    }

    public IActionResult Index()
    {
        ViewBag.DnsRecords = _dns.GetRecords();
        ViewBag.DhcpLeases = _dhcp.GetLeases();
        ViewBag.Gateway = _gateway.GetStatus();
        return View();
    }

    [HttpGet]
    public IActionResult PcapLogger()
    {
        ViewBag.IsRunning = _pcapLogger.IsRunning;
        ViewBag.CurrentFilePath = _pcapLogger.CurrentFilePath;
        ViewBag.LastError = _pcapLogger.LastError;
        return View();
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
}
