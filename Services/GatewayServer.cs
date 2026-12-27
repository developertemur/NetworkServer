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
        _options = configuration.GetSection("Gateway").Get<GatewayOptions>()
            ?? throw new InvalidOperationException("config.json: Gateway section is required.");

        if (string.IsNullOrWhiteSpace(_options.Address) || !IPAddress.TryParse(_options.Address, out _))
            throw new InvalidOperationException("config.json: Gateway:Address must be a valid IPv4 address.");

        if (string.IsNullOrWhiteSpace(_options.SubnetMask) || !IPAddress.TryParse(_options.SubnetMask, out _))
            throw new InvalidOperationException("config.json: Gateway:SubnetMask must be a valid IPv4 subnet mask.");

        if (string.IsNullOrWhiteSpace(_options.PoolStart) || !IPAddress.TryParse(_options.PoolStart, out _))
            throw new InvalidOperationException("config.json: Gateway:PoolStart must be a valid IPv4 address.");

        if (string.IsNullOrWhiteSpace(_options.PoolEnd) || !IPAddress.TryParse(_options.PoolEnd, out _))
            throw new InvalidOperationException("config.json: Gateway:PoolEnd must be a valid IPv4 address.");

        if (string.IsNullOrWhiteSpace(_options.WanInterface) || string.IsNullOrWhiteSpace(_options.LanInterface))
            throw new InvalidOperationException("config.json: Gateway:WanInterface and Gateway:LanInterface are required.");
    }

    public GatewayOptions Options => _options;

    public void UpdateOptions(GatewayOptions options)
    {
        if (!IPAddress.TryParse(options.Address, out _))
            throw new InvalidOperationException($"Invalid gateway address: {options.Address}");
        if (!IPAddress.TryParse(options.SubnetMask, out _))
            throw new InvalidOperationException($"Invalid gateway subnet mask: {options.SubnetMask}");

        _options.Address = options.Address;
        _options.SubnetMask = options.SubnetMask;
        _options.PoolStart = options.PoolStart;
        _options.PoolEnd = options.PoolEnd;
        _options.EnableIpForwarding = options.EnableIpForwarding;
        _options.EnableNat = options.EnableNat;
        _options.ConfigureLinuxNetworking = options.ConfigureLinuxNetworking;
        _options.WanInterface = options.WanInterface;
        _options.LanInterface = options.LanInterface;
    }

    public async Task ConfigureAsync(CancellationToken cancellationToken = default, bool force = false)
    {
        if (!force && !_options.ConfigureLinuxNetworking && !_options.EnableIpForwarding && !_options.EnableNat)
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

        await RunCommandAsync(
            "sysctl",
            ["-w", _options.EnableIpForwarding ? "net.ipv4.ip_forward=1" : "net.ipv4.ip_forward=0"],
            cancellationToken);

        if (!_options.EnableIpForwarding)
            _logger.LogWarning("IP forwarding is disabled.");

        int prefixLength = ToPrefixLength(_options.SubnetMask);
        string networkCidr = GetNetworkAddress(_options.Address, _options.SubnetMask) + $"/{prefixLength}";

        // 1. IP manzilni LAN interfeysiga biriktirish va interfeysni ko'tarish
        await RunCommandAsync("ip", ["addr", "replace", $"{_options.Address}/{prefixLength}", "dev", _options.LanInterface], cancellationToken);
        await RunCommandAsync("ip", ["link", "set", "dev", _options.LanInterface, "up"], cancellationToken);
        
        // 3. DHCP (UDP 67, 68) paketlariga ruxsat berish
        await EnsureIptablesRuleAsync(["-A", "INPUT", "-i", _options.LanInterface, "-p", "udp", "--dport", "67:68", "--sport", "67:68", "-j", "ACCEPT"], cancellationToken);

        // 4. Trafikni yo'naltirish (FORWARD chain)
        await EnsureIptablesRuleAsync(["-A", "FORWARD", "-i", _options.LanInterface, "-o", _options.WanInterface, "-j", "ACCEPT"], cancellationToken);
        await EnsureIptablesRuleAsync(["-A", "FORWARD", "-i", _options.WanInterface, "-o", _options.LanInterface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"], cancellationToken);

        // 5. NAT / MASQUERADE (Butun LAN subneti uchun)
        var natRule = new[] { "-t", "nat", "-A", "POSTROUTING", "-s", networkCidr, "-o", _options.WanInterface, "-j", "MASQUERADE" };
        if (_options.EnableNat)
        {
            await EnsureIptablesRuleAsync(natRule, cancellationToken);
        }
        else
        {
            var deleteRule = natRule.ToArray();
            int appendIndex = Array.IndexOf(deleteRule, "-A");
            if (appendIndex >= 0)
                deleteRule[appendIndex] = "-D";
            await RunCommandAsync("iptables", deleteRule, cancellationToken, throwOnError: false);
        }

        _logger.LogInformation("Linux gateway configured successfully: {LanInterface} ({Subnet}) -> {WanInterface}", 
            _options.LanInterface, networkCidr, _options.WanInterface);
    }

    public async Task<GatewayStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var interfaceUp = NetworkInterface.GetAllNetworkInterfaces()
            .Any(networkInterface => networkInterface.Name == _options.LanInterface && networkInterface.OperationalStatus == OperationalStatus.Up);

        bool ipForwardingEnabled = _options.EnableIpForwarding;
        bool natEnabled = _options.EnableNat;
        bool natStatusAvailable = true;
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            var forwardingState = await File.ReadAllTextAsync("/proc/sys/net/ipv4/ip_forward", cancellationToken);
            ipForwardingEnabled = forwardingState.Trim() == "1";

            if (Environment.UserName == "root")
            {
                try
                {
                    int prefixLength = ToPrefixLength(_options.SubnetMask);
                    string networkCidr = GetNetworkAddress(_options.Address, _options.SubnetMask) + $"/{prefixLength}";
                    string[] natCheck = ["-t", "nat", "-C", "POSTROUTING", "-s", networkCidr, "-o", _options.WanInterface, "-j", "MASQUERADE"];
                    natEnabled = await RunCommandAsync("iptables", natCheck, cancellationToken, throwOnError: false) == 0;
                }
                catch (System.ComponentModel.Win32Exception ex)
                {
                    _logger.LogError(ex, "Unable to inspect the NAT rule because iptables could not be started.");
                    natStatusAvailable = false;
                }
            }
            else
            {
                natStatusAvailable = false;
            }
        }

        return new GatewayStatus(
            _options.Address,
            _options.SubnetMask,
            interfaceUp,
            ipForwardingEnabled,
            natEnabled,
            natStatusAvailable);
    }

    public void LogStartup()
    {
        _logger.LogInformation(
            "Gateway configured: {Address}/{SubnetMask}; Interface ({LanInt}); IP forwarding requested: {IpForwarding}; NAT requested: {Nat}",
            _options.Address,
            _options.SubnetMask,
            _options.LanInterface,
            _options.EnableIpForwarding,
            _options.EnableNat);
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
    public required string Address { get; set; }
    public required string SubnetMask { get; set; }
    public required string PoolStart { get; set; }
    public required string PoolEnd { get; set; }
    public bool EnableIpForwarding { get; set; }
    public bool EnableNat { get; set; }
    public bool ConfigureLinuxNetworking { get; set; }
    public required string WanInterface { get; set; }
    public required string LanInterface { get; set; }

    public GatewayOptions Copy() => new()
    {
        Address = Address,
        SubnetMask = SubnetMask,
        PoolStart = PoolStart,
        PoolEnd = PoolEnd,
        EnableIpForwarding = EnableIpForwarding,
        EnableNat = EnableNat,
        ConfigureLinuxNetworking = ConfigureLinuxNetworking,
        WanInterface = WanInterface,
        LanInterface = LanInterface
    };
}

public sealed record GatewayStatus(
    string Address,
    string SubnetMask,
    bool InterfaceUp,
    bool IpForwardingEnabled,
    bool NatEnabled,
    bool NatStatusAvailable);