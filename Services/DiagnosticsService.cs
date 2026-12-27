using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace NetworkServer.Services;

public sealed class DiagnosticsService
{
    private readonly GatewayServer _gateway;
    private readonly DhcpServer _dhcp;
    private readonly DnsServer _dns;
    private readonly ConfigurationService _configuration;

    public DiagnosticsService(
        GatewayServer gateway,
        DhcpServer dhcp,
        DnsServer dns,
        ConfigurationService configuration)
    {
        _gateway = gateway;
        _dhcp = dhcp;
        _dns = dns;
        _configuration = configuration;
    }

    public async Task<IReadOnlyList<DiagnosticCheck>> GetChecksAsync(CancellationToken cancellationToken)
    {
        var options = _gateway.Options;
        var checks = new List<DiagnosticCheck>();
        var interfaces = NetworkInterface.GetAllNetworkInterfaces();
        var lan = interfaces.FirstOrDefault(item =>
            item.Name.Equals(options.LanInterface, StringComparison.Ordinal));
        var wan = interfaces.FirstOrDefault(item =>
            item.Name.Equals(options.WanInterface, StringComparison.Ordinal));

        checks.Add(new DiagnosticCheck(
            "LAN interfeysi",
            lan?.OperationalStatus == OperationalStatus.Up,
            lan is null ? $"{options.LanInterface}: topilmadi" : $"{lan.Name}: {lan.OperationalStatus}"));
        checks.Add(new DiagnosticCheck(
            "WAN interfeysi",
            wan?.OperationalStatus == OperationalStatus.Up,
            wan is null ? $"{options.WanInterface}: topilmadi" : $"{wan.Name}: {wan.OperationalStatus}"));
        checks.Add(new DiagnosticCheck(
            "DHCP xizmati",
            _dhcp.IsRunning,
            _dhcp.IsRunning ? "UDP 67 tinglanmoqda" : "DHCP server ishga tushmagan"));
        checks.Add(new DiagnosticCheck(
            "DNS xizmati",
            _dns.IsRunning,
            _dns.IsRunning ? "UDP 53 tinglanmoqda" : "DNS server ishga tushmagan"));

        var gatewayAddress = IPAddress.Parse(options.Address);
        bool addressAssigned = lan?.GetIPProperties().UnicastAddresses
            .Any(item => item.Address.Equals(gatewayAddress)) == true;
        checks.Add(new DiagnosticCheck(
            "LAN gateway IP",
            addressAssigned,
            addressAssigned ? $"{options.Address} LAN kartasida mavjud" : $"{options.Address} {options.LanInterface} kartasiga biriktirilmagan"));

        bool wanHasDefaultGateway = wan?.GetIPProperties().GatewayAddresses
            .Any(item => item.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                         !item.Address.Equals(IPAddress.Any)) == true;
        checks.Add(new DiagnosticCheck(
            "WAN default route",
            wanHasDefaultGateway,
            wanHasDefaultGateway ? "WAN interfeysda default gateway bor" : "WAN interfeysda default gateway topilmadi"));

        var gatewayStatus = await _gateway.GetStatusAsync(cancellationToken);
        checks.Add(new DiagnosticCheck(
            "IP forwarding",
            gatewayStatus.IpForwardingEnabled,
            gatewayStatus.IpForwardingEnabled ? "Yoqilgan" : "O'chirilgan"));
        checks.Add(new DiagnosticCheck(
            "NAT qoidasi",
            gatewayStatus.NatStatusAvailable && gatewayStatus.NatEnabled,
            !gatewayStatus.NatStatusAvailable
                ? "Amaldagi holatni tekshirib bo'lmadi (root yoki iptables talab qilinadi)"
                : gatewayStatus.NatEnabled ? "MASQUERADE qoidasi topildi" : "MASQUERADE qoidasi topilmadi"));

        int activeLeases = _dhcp.GetLeases().Count;
        var poolCapacity = GatewayServer.GetPoolCapacity(options);
        checks.Add(new DiagnosticCheck(
            "DHCP pool",
            activeLeases < poolCapacity,
            $"{activeLeases} ta faol/reservatsiya lease, pool sig'imi {poolCapacity}"));

        checks.Add(new DiagnosticCheck(
            "Lease zaxira fayli",
            File.Exists(_dhcp.LeaseFilePath) || activeLeases == 0,
            File.Exists(_dhcp.LeaseFilePath) ? _dhcp.LeaseFilePath : "Lease fayli hozircha yaratilmagan"));
        checks.Add(new DiagnosticCheck(
            "config.json backup",
            File.Exists(_configuration.BackupFilePath),
            File.Exists(_configuration.BackupFilePath) ? "Zaxira mavjud" : "Birinchi sozlama o'zgarishidan keyin yaratiladi"));

        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            checks.Add(new DiagnosticCheck("Linux gateway qo'llash", false, "Host Linux emas"));
        }

        return checks;
    }
}

public sealed record DiagnosticCheck(string Name, bool Success, string Details);
