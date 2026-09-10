using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace NetworkServer.Services;

public sealed class NetworkHostedService : IHostedService
{
    private readonly ILogger<NetworkHostedService> _logger;
    private readonly GatewayServer _gatewayServer;
    private readonly DhcpServer _dhcpServer;
    private readonly DnsServer _dnsServer;
    private readonly PcapLoggerService _pcapLoggerService;
    
    private CancellationTokenSource? _cts;
    private Task? _dhcpTask;
    private Task? _dnsTask;

    public NetworkHostedService(
        ILogger<NetworkHostedService> logger,
        GatewayServer gatewayServer,
        DhcpServer dhcpServer,
        DnsServer dnsServer,
        PcapLoggerService pcapLoggerService)
    {
        _logger = logger;
        _gatewayServer = gatewayServer;
        _dhcpServer = dhcpServer;
        _dnsServer = dnsServer;
        _pcapLoggerService = pcapLoggerService;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("Tarmoq xizmatlari ishga tushirilmoqda...");

        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        // 1. Birinchi bo'lib Linux interfeysi, IP Forwarding va IPTables (NAT) sozlanadi
        _logger.LogInformation("[1/4] Linux Gateway sozlanmoqda...");
        await _gatewayServer.ConfigureAsync(_cts.Token);
        _gatewayServer.LogStartup();

        // 2. Wireshark uchun PCAP monitoring xizmati ishga tushiriladi
        //_logger.LogInformation("[2/4] PCAP Traffic Capture xizmati ishga tushirilmoqda...");
        //await _pcapLoggerService.StartAsync(_cts.Token);

        // 3. DNS Proxy xizmati fonda ishga tushiriladi
        _logger.LogInformation("[3/4] DNS Proxy xizmati ishga tushirilmoqda...");
        _dnsTask = _dnsServer.StartAsync(_cts.Token);

        // 4. DHCP Server xizmati fonda ishga tushiriladi
        _logger.LogInformation("[4/4] DHCP Server xizmati ishga tushirilmoqda...");
        _dhcpTask = _dhcpServer.StartAsync(_cts.Token);

        _logger.LogInformation("Barcha tarmoq xizmatlari muvaffaqiyatli ishga tushirildi.");
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        _logger.LogWarning("Tarmoq xizmatlari to'xtatilmoqda...");

        // Barcha foniydagi vazifalarga bekor qilish signalini yuborish
        _cts?.Cancel();

        // PCAP yozuvchi va DNS/DHCP soketlarini xavfsiz yopish
        if (_pcapLoggerService != null)
        {
            await _pcapLoggerService.StopAsync(cancellationToken);
        }

        if (_dnsTask != null || _dhcpTask != null)
        {
            await Task.WhenAll(
                _dnsTask ?? Task.CompletedTask, 
                _dhcpTask ?? Task.CompletedTask
            );
        }

        _cts?.Dispose();
        _logger.LogInformation("Barcha tarmoq xizmatlari to'xtatildi.");
    }
}