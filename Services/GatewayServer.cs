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

        ValidateOptions(_options);
    }

    public GatewayOptions Options => _options;

    public void UpdateOptions(GatewayOptions options)
    {
        ValidateOptions(options);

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

    public static void ValidateOptions(GatewayOptions options)
    {
        if (!IPAddress.TryParse(options.Address, out var address) || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            throw new InvalidOperationException("Gateway address IPv4 formatida bo'lishi kerak.");
        if (!IPAddress.TryParse(options.SubnetMask, out var mask) || mask.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            throw new InvalidOperationException("Subnet mask IPv4 formatida bo'lishi kerak.");
        if (!IPAddress.TryParse(options.PoolStart, out var poolStart) || poolStart.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            throw new InvalidOperationException("DHCP pool boshlanishi IPv4 manzil bo'lishi kerak.");
        if (!IPAddress.TryParse(options.PoolEnd, out var poolEnd) || poolEnd.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            throw new InvalidOperationException("DHCP pool tugashi IPv4 manzil bo'lishi kerak.");
        if (string.IsNullOrWhiteSpace(options.WanInterface) || string.IsNullOrWhiteSpace(options.LanInterface))
            throw new InvalidOperationException("WAN va LAN interfeys nomlari kiritilishi kerak.");
        if (options.WanInterface.Equals(options.LanInterface, StringComparison.Ordinal))
            throw new InvalidOperationException("WAN va LAN interfeyslari bir xil bo'lishi mumkin emas.");

        uint maskValue = ToUInt32(mask);
        uint invertedMask = ~maskValue;
        int prefix = ToPrefixLength(mask.ToString());
        if (prefix == 0 || prefix > 30 || (invertedMask & (invertedMask + 1)) != 0)
            throw new InvalidOperationException("Subnet mask noto'g'ri.");

        uint start = ToUInt32(poolStart);
        uint end = ToUInt32(poolEnd);
        uint gateway = ToUInt32(address);
        uint network = ToUInt32(GetNetworkAddress(address.ToString(), mask.ToString()));
        uint broadcast = network | invertedMask;
        if (gateway <= network || gateway >= broadcast)
            throw new InvalidOperationException("Gateway IP subnetning network yoki broadcast manzili bo'lmasligi kerak.");
        if (start > end)
            throw new InvalidOperationException("DHCP pool boshlanishi tugashidan katta bo'lmasligi kerak.");
        if (ToUInt32(GetNetworkAddress(poolStart.ToString(), mask.ToString())) != network ||
            ToUInt32(GetNetworkAddress(poolEnd.ToString(), mask.ToString())) != network)
            throw new InvalidOperationException("DHCP pool gateway subnetining ichida bo'lishi kerak.");
        if (start <= network || end >= broadcast)
            throw new InvalidOperationException("DHCP pool network va broadcast manzillarini o'z ichiga olmasligi kerak.");
        if (start <= gateway && gateway <= end)
            throw new InvalidOperationException("Gateway IP manzili DHCP pool ichida bo'lmasligi kerak.");
    }

    private static uint ToUInt32(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    public static long GetPoolCapacity(GatewayOptions options)
    {
        var start = ToUInt32(IPAddress.Parse(options.PoolStart));
        var end = ToUInt32(IPAddress.Parse(options.PoolEnd));
        return end >= start ? (long)end - start + 1 : 0;
    }

    public async Task ConfigureAsync(
        CancellationToken cancellationToken = default,
        bool force = false,
        GatewayOptions? previousOptions = null)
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

        if (previousOptions is not null)
            await RemovePreviousRulesAsync(previousOptions, cancellationToken);

        await RunCommandAsync(
            "sysctl",
            ["-w", _options.EnableIpForwarding ? "net.ipv4.ip_forward=1" : "net.ipv4.ip_forward=0"],
            cancellationToken);
        await File.WriteAllTextAsync(
            "/etc/sysctl.d/99-networkserver.conf",
            $"net.ipv4.ip_forward={(_options.EnableIpForwarding ? 1 : 0)}{Environment.NewLine}",
            cancellationToken);

        if (!_options.EnableIpForwarding)
            _logger.LogWarning("IP forwarding is disabled.");

        int prefixLength = ToPrefixLength(_options.SubnetMask);
        string networkCidr = GetNetworkAddress(_options.Address, _options.SubnetMask) + $"/{prefixLength}";

        if (_options.ConfigureLinuxNetworking)
        {
            await RunCommandAsync("ip", ["addr", "replace", $"{_options.Address}/{prefixLength}", "dev", _options.LanInterface], cancellationToken);
            await RunCommandAsync("ip", ["link", "set", "dev", _options.LanInterface, "up"], cancellationToken);
        }

        await EnsureIptablesRuleAsync(["-A", "INPUT", "-i", _options.LanInterface, "-p", "udp", "--dport", "67:68", "--sport", "67:68", "-j", "ACCEPT"], cancellationToken);

        var outboundForwardRule = new[] { "-A", "FORWARD", "-i", _options.LanInterface, "-o", _options.WanInterface, "-j", "ACCEPT" };
        var inboundForwardRule = new[] { "-A", "FORWARD", "-i", _options.WanInterface, "-o", _options.LanInterface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT" };
        if (_options.EnableIpForwarding)
        {
            await EnsureIptablesRuleAsync(outboundForwardRule, cancellationToken);
            await EnsureIptablesRuleAsync(inboundForwardRule, cancellationToken);
        }
        else
        {
            await DeleteIptablesRuleAsync(outboundForwardRule, cancellationToken);
            await DeleteIptablesRuleAsync(inboundForwardRule, cancellationToken);
        }

        var natRule = new[] { "-t", "nat", "-A", "POSTROUTING", "-s", networkCidr, "-o", _options.WanInterface, "-j", "MASQUERADE" };
        if (_options.EnableNat)
        {
            await EnsureIptablesRuleAsync(natRule, cancellationToken);
        }
        else
        {
            await DeleteIptablesRuleAsync(natRule, cancellationToken);
        }

        _logger.LogInformation("Linux gateway configured successfully: {LanInterface} ({Subnet}) -> {WanInterface}", 
            _options.LanInterface, networkCidr, _options.WanInterface);
    }

    private async Task RemovePreviousRulesAsync(GatewayOptions previous, CancellationToken cancellationToken)
    {
        int previousPrefix = ToPrefixLength(previous.SubnetMask);
        string previousNetwork = GetNetworkAddress(previous.Address, previous.SubnetMask) + $"/{previousPrefix}";

        if (previous.ConfigureLinuxNetworking &&
            (!previous.Address.Equals(_options.Address, StringComparison.Ordinal) ||
             !previous.LanInterface.Equals(_options.LanInterface, StringComparison.Ordinal)))
        {
            await RunCommandAsync(
                "ip",
                ["addr", "del", $"{previous.Address}/{previousPrefix}", "dev", previous.LanInterface],
                cancellationToken,
                throwOnError: false);
        }

        if (!previous.LanInterface.Equals(_options.LanInterface, StringComparison.Ordinal))
        {
            await DeleteIptablesRuleAsync(
                ["-A", "INPUT", "-i", previous.LanInterface, "-p", "udp", "--dport", "67:68", "--sport", "67:68", "-j", "ACCEPT"],
                cancellationToken);
        }

        var oldOutboundForward = new[] { "-A", "FORWARD", "-i", previous.LanInterface, "-o", previous.WanInterface, "-j", "ACCEPT" };
        var oldInboundForward = new[] { "-A", "FORWARD", "-i", previous.WanInterface, "-o", previous.LanInterface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT" };
        if (!previous.EnableIpForwarding ||
            !previous.LanInterface.Equals(_options.LanInterface, StringComparison.Ordinal) ||
            !previous.WanInterface.Equals(_options.WanInterface, StringComparison.Ordinal))
        {
            await DeleteIptablesRuleAsync(oldOutboundForward, cancellationToken);
            await DeleteIptablesRuleAsync(oldInboundForward, cancellationToken);
        }

        var oldNatRule = new[] { "-t", "nat", "-A", "POSTROUTING", "-s", previousNetwork, "-o", previous.WanInterface, "-j", "MASQUERADE" };
        if (!previous.EnableNat ||
            !previousNetwork.Equals(GetNetworkAddress(_options.Address, _options.SubnetMask) + $"/{ToPrefixLength(_options.SubnetMask)}", StringComparison.Ordinal) ||
            !previous.WanInterface.Equals(_options.WanInterface, StringComparison.Ordinal))
        {
            await DeleteIptablesRuleAsync(oldNatRule, cancellationToken);
        }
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

    private static async Task DeleteIptablesRuleAsync(
        IReadOnlyList<string> appendArguments,
        CancellationToken cancellationToken)
    {
        var deleteArguments = appendArguments.ToArray();
        int appendIndex = Array.IndexOf(deleteArguments, "-A");
        if (appendIndex >= 0)
            deleteArguments[appendIndex] = "-D";

        var checkArguments = appendArguments.ToArray();
        int checkIndex = Array.IndexOf(checkArguments, "-A");
        if (checkIndex >= 0)
            checkArguments[checkIndex] = "-C";

        for (int attempt = 0; attempt < 100; attempt++)
        {
            if (await RunCommandAsync("iptables", checkArguments, cancellationToken, throwOnError: false) != 0)
                return;
            await RunCommandAsync("iptables", deleteArguments, cancellationToken);
        }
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