using System.Net;
using System.Net.NetworkInformation;
using System.Diagnostics;
using System.Runtime.InteropServices;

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

        await RunCommandAsync("ip", ["addr", "replace", $"{_options.Address}/{ToPrefixLength(_options.SubnetMask)}", "dev", _options.LanInterface], cancellationToken);
        await RunCommandAsync("ip", ["link", "set", "dev", _options.LanInterface, "up"], cancellationToken);
        await RunCommandAsync("sysctl", ["-w", "net.ipv4.ip_forward=1"], cancellationToken);

        await EnsureIptablesRuleAsync(["-A", "FORWARD", "-i", _options.LanInterface, "-o", _options.WanInterface, "-j", "ACCEPT"], cancellationToken);
        await EnsureIptablesRuleAsync(["-A", "FORWARD", "-i", _options.WanInterface, "-o", _options.LanInterface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"], cancellationToken);
        await EnsureIptablesRuleAsync(["-t", "nat", "-A", "POSTROUTING", "-s", $"{_options.Address}/{ToPrefixLength(_options.SubnetMask)}", "-o", _options.WanInterface, "-j", "MASQUERADE"], cancellationToken);

        _logger.LogInformation("Linux gateway configured: {LanInterface} -> {WanInterface}", _options.LanInterface, _options.WanInterface);
    }

    public GatewayStatus GetStatus()
    {
        var interfaceUp = NetworkInterface.GetAllNetworkInterfaces()
            .Any(networkInterface => networkInterface.OperationalStatus == OperationalStatus.Up);

        return new GatewayStatus(_options.Address, _options.SubnetMask, interfaceUp, _options.EnableIpForwarding);
    }

    public void LogStartup()
    {
        var status = GetStatus();
        _logger.LogInformation(
            "Gateway configured at {Address}/{SubnetMask}; network interface up: {InterfaceUp}; IP forwarding enabled: {IpForwarding}",
            status.Address,
            status.SubnetMask,
            status.InterfaceUp,
            status.IpForwardingEnabled);
    }

    private async Task EnsureIptablesRuleAsync(IReadOnlyList<string> appendArguments, CancellationToken cancellationToken)
    {
        var checkArguments = appendArguments.ToArray();
        checkArguments[Array.IndexOf(checkArguments, "-A")] = "-C";
        var checkResult = await RunCommandAsync("iptables", checkArguments, cancellationToken, throwOnError: false);
        if (checkResult == 0)
            return;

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

    private static int ToPrefixLength(string subnetMask)
    {
        var bytes = IPAddress.Parse(subnetMask).GetAddressBytes();
        var bits = string.Join(string.Empty, bytes.Select(value => Convert.ToString(value, 2).PadLeft(8, '0')));
        var prefixLength = bits.IndexOf('0');
        if (prefixLength >= 0 && bits[prefixLength..].Contains('1'))
            throw new InvalidOperationException($"Invalid non-contiguous subnet mask: {subnetMask}");

        return prefixLength < 0 ? 32 : prefixLength;
    }
}

public sealed class GatewayOptions
{
    public string Address { get; set; } = "192.168.10.1";
    public string SubnetMask { get; set; } = "255.255.255.0";
    public bool EnableIpForwarding { get; set; }
    public bool ConfigureLinuxNetworking { get; set; }
    public string WanInterface { get; set; } = string.Empty;
    public string LanInterface { get; set; } = string.Empty;
}

public sealed record GatewayStatus(
    string Address,
    string SubnetMask,
    bool InterfaceUp,
    bool IpForwardingEnabled);