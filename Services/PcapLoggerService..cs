using System.IO;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SharpPcap;
using SharpPcap.LibPcap;

namespace NetworkServer.Services;

public sealed class PcapLoggerService : BackgroundService
{
    private readonly ILogger<PcapLoggerService> _logger;
    private readonly GatewayOptions _options;
    
    private ILiveDevice? _device;
    private CaptureFileWriterDevice? _fileWriter;
    private readonly string _pcapFilePath;

    public PcapLoggerService(ILogger<PcapLoggerService> logger, GatewayServer gateway)
    {
        _logger = logger;
        _options = gateway.Options;

        // Pcap fayllarni saqlash uchun katalog va fayl nomini belgilash
        string dumpDir = Path.Combine(Directory.GetCurrentDirectory(), "captures");
        Directory.CreateDirectory(dumpDir);

        string fileName = $"traffic_{DateTime.Now:yyyyMMdd_HHmmss}.pcap";
        _pcapFilePath = Path.Combine(dumpDir, fileName);
    }

protected override Task ExecuteAsync(CancellationToken stoppingToken)
{
    try
    {
        // 1. Interfeyslar ro'yxatini yangilab olish
        var devices = CaptureDeviceList.Instance;
        devices.Refresh();

        if (devices.Count == 0)
        {
            _logger.LogError("PcapLogger: Hech qanday tarmoq interfeysi topilmadi. libpcap o'rnatilganini tekshiring.");
            return Task.CompletedTask;
        }

        // 2. Null-safe izlash (NullReferenceException oldini olish)
        _device = devices.FirstOrDefault(d => 
            (d.Name != null && d.Name.Equals(_options.LanInterface, StringComparison.OrdinalIgnoreCase)) ||
            (d.Description != null && d.Description.Contains(_options.LanInterface, StringComparison.OrdinalIgnoreCase)));

        if (_device == null)
        {
            _logger.LogError("PcapLogger: '{Interface}' interfeysi topilmadi. Mavjud interfeyslar:", _options.LanInterface);
            foreach (var dev in devices)
            {
                _logger.LogInformation(" - Name: {Name} | Desc: {Desc}", dev.Name ?? "N/A", dev.Description ?? "N/A");
            }
            return Task.CompletedTask;
        }

        // 3. SharpPcap uchun mos DeviceConfiguration yordamida ochish
        var configuration = new DeviceConfiguration
        {
            Mode = DeviceModes.Promiscuous,
            ReadTimeout = 1000
        };

        _device.Open(configuration);

        // 4. .pcap fayl yozuvchi qurilmani biriktirish
        _fileWriter = new CaptureFileWriterDevice(_pcapFilePath);
        _fileWriter.Open(_device);

        // 5. Paket kelganda ishlaydigan hodisa
        _device.OnPacketArrival += OnPacketArrival;

        // Capture-ni boshlash
        _device.StartCapture();
        _logger.LogInformation("Pcap capture started on '{DeviceName}'. File: {FilePath}", _device.Name, _pcapFilePath);

        stoppingToken.Register(StopCapture);
    }
    catch (Exception ex)
    {
        _logger.LogError(ex, "Pcap capture xizmatini ishga tushirishda xatolik yuz berdi.");
    }

    return Task.CompletedTask;
}

    private void OnPacketArrival(object sender, PacketCapture e)
    {
        try
        {
            var rawPacket = e.GetPacket();

            // Paketni faylga saqlash
            lock (_fileWriter!)
            {
                _fileWriter.Write(rawPacket);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Paketni Pcap faylga yozishda xatolik.");
        }
    }

    private void StopCapture()
    {
        try
        {
            if (_device != null && _device.Started)
            {
                _device.StopCapture();
                _device.Close();
                _logger.LogInformation("Pcap capture to'xtatildi.");
            }

            if (_fileWriter != null)
            {
                _fileWriter.Close();
                _logger.LogInformation("Pcap fayli yopildi: {FilePath}", _pcapFilePath);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Pcap capture-ni to'xtatishda xatolik.");
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        StopCapture();
        await base.StopAsync(cancellationToken);
    }
}