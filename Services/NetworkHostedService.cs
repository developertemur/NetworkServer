namespace NetworkServer.Services;

public class NetworkHostedService : BackgroundService
{
    private readonly DnsServer _dns;
    private readonly DhcpServer _dhcp;
    private readonly ILogger<NetworkHostedService> _logger;

    public NetworkHostedService(
        DnsServer dns,
        DhcpServer dhcp,
        ILogger<NetworkHostedService> logger)
    {
        _dns = dns;
        _dhcp = dhcp;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Starting DNS and DHCP services...");

        var dnsTask = _dns.StartAsync(stoppingToken);
        var dhcpTask = _dhcp.StartAsync(stoppingToken);

        await Task.WhenAll(dnsTask, dhcpTask);
    }
}
