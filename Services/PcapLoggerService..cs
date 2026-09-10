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
    private readonly object _captureLock = new();
    
    private ILiveDevice? _device;
    private PcapNgWriter? _fileWriter;
    private string? _pcapNgFilePath;
    private string? _lastError;

    public PcapLoggerService(ILogger<PcapLoggerService> logger, GatewayServer gateway)
    {
        _logger = logger;
        _options = gateway.Options;

        // Pcapng fayllarni saqlash uchun katalog va fayl nomini belgilash
        string dumpDir = Path.Combine(Directory.GetCurrentDirectory(), "captures");
        Directory.CreateDirectory(dumpDir);

        string fileName = $"traffic_{DateTime.Now:yyyyMMdd_HHmmss}.pcapng";
        _pcapNgFilePath = Path.Combine(dumpDir, fileName);
    }

    public bool IsRunning
    {
        get
        {
            lock (_captureLock)
            {
                return _device?.Started == true;
            }
        }
    }

    public string? CurrentFilePath
    {
        get
        {
            lock (_captureLock)
            {
                return _pcapNgFilePath;
            }
        }
    }

    public string? LastError
    {
        get
        {
            lock (_captureLock)
            {
                return _lastError;
            }
        }
    }

    public bool StartCapture(CancellationToken stoppingToken = default)
    {
        lock (_captureLock)
        {
            if (_device?.Started == true)
                return false;

            try
            {
                _lastError = null;
                var devices = CaptureDeviceList.Instance;
                devices.Refresh();

                if (devices.Count == 0)
                    throw new InvalidOperationException("Hech qanday tarmoq interfeysi topilmadi.");

                _device = devices.FirstOrDefault(d =>
                    (d.Name != null && d.Name.Equals(_options.LanInterface, StringComparison.OrdinalIgnoreCase)) ||
                    (d.Description != null && d.Description.Contains(_options.LanInterface, StringComparison.OrdinalIgnoreCase)));

                if (_device == null)
                    throw new InvalidOperationException($"'{_options.LanInterface}' interfeysi topilmadi.");

                var configuration = new DeviceConfiguration
                {
                    Mode = DeviceModes.Promiscuous,
                    ReadTimeout = 1000
                };

                _device.Open(configuration);
                _device.Filter = "tcp port 80 or tcp port 443";
                _fileWriter = new PcapNgWriter(_pcapNgFilePath!);
                _device.OnPacketArrival += OnPacketArrival;
                _device.StartCapture();
                stoppingToken.Register(() => StopCapture());

                _logger.LogInformation("Pcapng capture started on '{DeviceName}'. File: {FilePath}", _device.Name, _pcapNgFilePath);
                return true;
            }
            catch (Exception ex)
            {
                _lastError = ex.Message;
                _logger.LogError(ex, "Pcap capture xizmatini ishga tushirishda xatolik yuz berdi.");
                StopCaptureCore();
                return false;
            }
        }
    }

    public bool StopCapture()
    {
        lock (_captureLock)
        {
            bool wasRunning = _device?.Started == true || _fileWriter != null;
            StopCaptureCore();
            return wasRunning;
        }
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken)
    {
        StartCapture(stoppingToken);
        return Task.CompletedTask;
    }

    private void OnPacketArrival(object sender, PacketCapture e)
    {
        try
        {
            var rawPacket = e.GetPacket();

            // Paketni pcapng faylga saqlash
            lock (_captureLock)
            {
                _fileWriter?.Write(rawPacket);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Paketni pcapng faylga yozishda xatolik.");
        }
    }

    private void StopCaptureCore()
    {
        try
        {
            if (_device != null && _device.Started)
            {
                _device.OnPacketArrival -= OnPacketArrival;
                _device.StopCapture();
                _device.Close();
                _logger.LogInformation("Pcap capture to'xtatildi.");
            }

            _fileWriter?.Dispose();
            _logger.LogInformation("Pcapng fayli yopildi: {FilePath}", _pcapNgFilePath);
            _device = null;
            _fileWriter = null;
            string dumpDir = Path.Combine(Directory.GetCurrentDirectory(), "captures");
            Directory.CreateDirectory(dumpDir);
            string fileName = $"traffic_{DateTime.Now:yyyyMMdd_HHmmss}.pcapng";
            _pcapNgFilePath = Path.Combine(dumpDir, fileName);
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

sealed class PcapNgWriter : IDisposable
{
    private const uint SectionHeaderBlock = 0x0A0D0D0A;
    private const uint InterfaceDescriptionBlock = 0x00000001;
    private const uint EnhancedPacketBlock = 0x00000006;

    private readonly BinaryWriter _writer;
    private bool _headerWritten;

    public PcapNgWriter(string filePath)
    {
        _writer = new BinaryWriter(File.Create(filePath));
    }

    public void Write(RawCapture packet)
    {
        if (!_headerWritten)
        {
            WriteSectionHeader();
            WriteInterfaceDescription((ushort)packet.LinkLayerType);
            _headerWritten = true;
        }

        byte[] data = packet.Data;
        int padding = (4 - (data.Length % 4)) % 4;
        uint blockLength = checked((uint)(32 + data.Length + padding));
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000;

        _writer.Write(EnhancedPacketBlock);
        _writer.Write(blockLength);
        _writer.Write(0u);
        _writer.Write((uint)(timestamp >> 32));
        _writer.Write((uint)timestamp);
        _writer.Write((uint)data.Length);
        _writer.Write((uint)data.Length);
        _writer.Write(data);
        _writer.Write(new byte[padding]);
        _writer.Write(blockLength);
        _writer.Flush();
    }

    public void Dispose()
    {
        _writer.Dispose();
    }

    private void WriteSectionHeader()
    {
        _writer.Write(SectionHeaderBlock);
        _writer.Write(28u);
        _writer.Write(0x1A2B3C4Du);
        _writer.Write((ushort)1);
        _writer.Write((ushort)0);
        _writer.Write(ulong.MaxValue);
        _writer.Write(28u);
    }

    private void WriteInterfaceDescription(ushort linkLayerType)
    {
        _writer.Write(InterfaceDescriptionBlock);
        _writer.Write(20u);
        _writer.Write(linkLayerType);
        _writer.Write((ushort)0);
        _writer.Write(65535u);
        _writer.Write(20u);
    }
}