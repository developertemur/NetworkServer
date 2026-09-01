using System.Net;
using System.Net.NetworkInformation;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Numerics;

namespace NetworkServer.Services;

public sealed class GatewayServer
{
    private readonly ILogger<GatewayServer> _logger;
    private readonly GatewayOptions _options;

    public GatewayServer(IConfiguration configuration, ILogger<GatewayServer> logger)
    {
        _logger = logger;
        _options = configuration.GetSection("Gateway").Get<GatewayOptions>() ?? new GatewayOptions();

        if (!IPAddress.TryParse(_options.Address, out _))
            throw new InvalidOperationException($"Invalid gateway address: {_options.Address}");

        if (!IPAddress.TryParse(_options.SubnetMask, out _))
            throw new InvalidOperationException($"Invalid gateway subnet mask: {_options.SubnetMask}");
    }

    public GatewayOptions Options => _options;

    public async Task ConfigureAsync(CancellationToken cancellationToken = default)
    {
        if (!_options.ConfigureLinuxNetworking)
        {
            _logger.LogInformation("Linux gateway configuration is disabled.");
            return;
        }

        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            _logger.LogWarning("Linux gateway configuration was requested, but this host is not Linux.");
            return;
        }

        if (string.IsNullOrWhiteSpace(_options.WanInterface) || string.IsNullOrWhiteSpace(_options.LanInterface))
            throw new InvalidOperationException("Gateway.WanInterface and Gateway.LanInterface are required.");

        if (Environment.UserName != "root")
            throw new InvalidOperationException("Linux gateway configuration requires root privileges.");

        if (!_options.EnableIpForwarding)
            throw new InvalidOperationException("Gateway.EnableIpForwarding must be true when Linux gateway configuration is enabled.");

        int prefixLength = ToPrefixLength(_options.SubnetMask);
        string networkCidr = GetNetworkAddress(_options.Address, _options.SubnetMask) + $"/{prefixLength}";

        // 1. IP manzilni LAN interfeysiga biriktirish va interfeysni ko'tarish
        await RunCommandAsync("ip", ["addr", "replace", $"{_options.Address}/{prefixLength}", "dev", _options.LanInterface], cancellationToken);
        await RunCommandAsync("ip", ["link", "set", "dev", _options.LanInterface, "up"], cancellationToken);
        
        // 2. IP Forwarding-ni yoqish
        await RunCommandAsync("sysctl", ["-w", "net.ipv4.ip_forward=1"], cancellationToken);

        // 3. DHCP (UDP 67, 68) paketlariga ruxsat berish
        await EnsureIptablesRuleAsync(["-A", "INPUT", "-i", _options.LanInterface, "-p", "udp", "--dport", "67:68", "--sport", "67:68", "-j", "ACCEPT"], cancellationToken);

        // 4. Trafikni yo'naltirish (FORWARD chain)
        await EnsureIptablesRuleAsync(["-A", "FORWARD", "-i", _options.LanInterface, "-o", _options.WanInterface, "-j", "ACCEPT"], cancellationToken);
        await EnsureIptablesRuleAsync(["-A", "FORWARD", "-i", _options.WanInterface, "-o", _options.LanInterface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"], cancellationToken);

        // 5. NAT / MASQUERADE (Butun LAN subneti uchun)
        await EnsureIptablesRuleAsync(["-t", "nat", "-A", "POSTROUTING", "-s", networkCidr, "-o", _options.WanInterface, "-j", "MASQUERADE"], cancellationToken);

        _logger.LogInformation("Linux gateway configured successfully: {LanInterface} ({Subnet}) -> {WanInterface}", 
            _options.LanInterface, networkCidr, _options.WanInterface);
    }

    public GatewayStatus GetStatus()
    {
        var interfaceUp = NetworkInterface.GetAllNetworkInterfaces()
            .Any(networkInterface => networkInterface.Name == _options.LanInterface && networkInterface.OperationalStatus == OperationalStatus.Up);

        return new GatewayStatus(_options.Address, _options.SubnetMask, interfaceUp, _options.EnableIpForwarding);
    }

    public void LogStartup()
    {
        var status = GetStatus();
        _logger.LogInformation(
            "Gateway status: {Address}/{SubnetMask}; Interface ({LanInt}) up: {InterfaceUp}; IP forwarding: {IpForwarding}",
            status.Address,
            status.SubnetMask,
            _options.LanInterface,
            status.InterfaceUp,
            status.IpForwardingEnabled);
    }

    private async Task EnsureIptablesRuleAsync(IReadOnlyList<string> appendArguments, CancellationToken cancellationToken)
    {
        var checkArguments = appendArguments.ToArray();
        
        // '-A' o'rniga '-C' (check) qo'yamiz
        int idx = Array.IndexOf(checkArguments, "-A");
        if (idx != -1)
        {
            checkArguments[idx] = "-C";
        }

        var checkResult = await RunCommandAsync("iptables", checkArguments, cancellationToken, throwOnError: false);
        if (checkResult == 0)
            return; // Qoida allaqachon mavjud

        await RunCommandAsync("iptables", appendArguments, cancellationToken);
    }

    private static async Task<int> RunCommandAsync(string fileName, IEnumerable<string> arguments, CancellationToken cancellationToken, bool throwOnError = true)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };

        foreach (var argument in arguments)
            process.StartInfo.ArgumentList.Add(argument);

        process.Start();
        await process.WaitForExitAsync(cancellationToken);

        if (process.ExitCode != 0 && throwOnError)
        {
            var error = await process.StandardError.ReadToEndAsync(cancellationToken);
            throw new InvalidOperationException($"{fileName} failed ({process.ExitCode}): {error.Trim()}");
        }

        return process.ExitCode;
    }

    // IP va Subnet orqali Tarmoq manzilini (Network Address) hisoblash (masalan: 192.168.10.0)
    private static IPAddress GetNetworkAddress(string ipAddress, string subnetMask)
    {
        byte[] ipBytes = IPAddress.Parse(ipAddress).GetAddressBytes();
        byte[] maskBytes = IPAddress.Parse(subnetMask).GetAddressBytes();
        byte[] networkBytes = new byte[ipBytes.Length];

        for (int i = 0; i < ipBytes.Length; i++)
        {
            networkBytes[i] = (byte)(ipBytes[i] & maskBytes[i]);
        }

        return new IPAddress(networkBytes);
    }

    // Subnet Mask ni CIDR prefiksiga o'tkazish (masalan: 255.255.255.0 -> 24)
    private static int ToPrefixLength(string subnetMask)
    {
        byte[] bytes = IPAddress.Parse(subnetMask).GetAddressBytes();
        int prefixLength = 0;

        foreach (byte b in bytes)
        {
            prefixLength += BitOperations.PopCount(b);
        }

        return prefixLength;
    }
}

public sealed class GatewayOptions
{
    public string Address { get; set; }
    public string SubnetMask { get; set; }
    public string PoolStart { get; set; }
    public string PoolEnd { get; set; }
    public bool EnableIpForwarding { get; set; } 
    public bool ConfigureLinuxNetworking { get; set; }
    public string WanInterface { get; set; }
    public string LanInterface { get; set; }
}

public sealed record GatewayStatus(
    string Address,
    string SubnetMask,
    bool InterfaceUp,
    bool IpForwardingEnabled);