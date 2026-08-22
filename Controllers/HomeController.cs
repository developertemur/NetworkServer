using Microsoft.AspNetCore.Mvc;
using NetworkServer.Services;

namespace NetworkServer.Controllers;

public class HomeController : Controller
{
    private readonly DnsServer _dns;
    private readonly DhcpServer _dhcp;
    private readonly GatewayServer _gateway;

    public HomeController(DnsServer dns, DhcpServer dhcp, GatewayServer gateway)
    {
        _dns = dns;
        _dhcp = dhcp;
        _gateway = gateway;
    }

    public IActionResult Index()
    {
        ViewBag.DnsRecords = _dns.GetRecords();
        ViewBag.DhcpLeases = _dhcp.GetLeases();
        ViewBag.Gateway = _gateway.GetStatus();
        return View();
    }
}
