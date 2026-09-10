using System.IO;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;

namespace NetworkServer.Services;

public sealed class PcapLoggerService : BackgroundService
{
    private readonly ILogger<PcapLoggerService> _logger;
    private readonly GatewayOptions _options;
    private readonly object _captureLock = new();
    private readonly string _captureDirectory;
    
    private ILiveDevice? _device;
    private PcapNgWriter? _fileWriter;
    private string? _pcapNgFilePath;
    private string? _lastError;
    
    public static string GetTcpFlagMeaning(int flags)
    {
        var result = new List<string>();

        if ((flags & 0x01) != 0)
            result.Add("FIN - Ulanishni tugatish");

        if ((flags & 0x02) != 0)
            result.Add("SYN - TCP ulanishini boshlash");

        if ((flags & 0x04) != 0)
            result.Add("RST - Ulanishni majburiy qayta tiklash/bekor qilish");

        if ((flags & 0x08) != 0)
            result.Add("PSH - Ma'lumotni darhol yuqori qatlamga uzatish");

        if ((flags & 0x10) != 0)
            result.Add("ACK - Tasdiqlash (Acknowledgment)");

        if ((flags & 0x20) != 0)
            result.Add("URG - Shoshilinch ma'lumot mavjud");

        if ((flags & 0x40) != 0)
            result.Add("ECE - ECN congestion bildirgichi");

        if ((flags & 0x80) != 0)
            result.Add("CWR - Congestion Window Reduced");

        if (result.Count == 0)
            return "Unknown / NULL flags";

        return string.Join(Environment.NewLine, result);
    }

    public PcapLoggerService(ILogger<PcapLoggerService> logger, GatewayServer gateway)
    {
        _logger = logger;
        _options = gateway.Options;

        // Pcapng fayllarni saqlash uchun katalog va fayl nomini belgilash
        _captureDirectory = Path.Combine(Directory.GetCurrentDirectory(), "captures");
        Directory.CreateDirectory(_captureDirectory);

        string fileName = $"traffic_{DateTime.Now:yyyyMMdd_HHmmss}.pcapng";
        _pcapNgFilePath = Path.Combine(_captureDirectory, fileName);
    }

    public IReadOnlyList<string> GetCaptureFiles()
    {
        return Directory
            .EnumerateFiles(_captureDirectory, "*.pcapng")
            .Select(Path.GetFileName)
            .Where(fileName => fileName != null)
            .Cast<string>()
            .OrderByDescending(fileName => fileName)
            .ToList();
    }

    public IReadOnlyList<PcapPacketRow> ReadCapture(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName) || fileName != Path.GetFileName(fileName))
            throw new ArgumentException("Pcapng fayl nomi noto'g'ri.", nameof(fileName));

        string filePath = Path.Combine(_captureDirectory, fileName);
        if (!File.Exists(filePath))
            throw new FileNotFoundException("Pcapng fayl topilmadi.", fileName);

        var packets = new List<PcapPacketRow>();
        using var reader = new CaptureFileReaderDevice(filePath);
        reader.Open();

        while (reader.GetNextPacket(out PacketCapture capture) == GetPacketStatus.PacketRead)
        {
            RawCapture rawPacket = capture.GetPacket();
            var packet = Packet.ParsePacket(rawPacket.LinkLayerType, rawPacket.Data);
            var ipPacket = packet.Extract<IPPacket>();
            var tcpPacket = packet.Extract<TcpPacket>();
            string tcpFlags = tcpPacket?.Flags.ToString() ?? "-";
            string payloadHex = tcpPacket?.PayloadData is { Length: > 0 } payload
                ? Convert.ToHexString(payload)
                : "-";
            string details = $"Frame: {rawPacket.LinkLayerType}\n" +
                $"Frame length: {rawPacket.Data.Length} bytes\n" +
                $"IP version: {ipPacket?.Version.ToString() ?? "-"}\n" +
                $"IP header length: {ipPacket?.HeaderLength.ToString() ?? "-"} bytes\n" +
                $"IP total length: {ipPacket?.TotalLength.ToString() ?? "-"} bytes\n" +
                $"TTL / Hop limit: {ipPacket?.TimeToLive.ToString() ?? ipPacket?.HopLimit.ToString() ?? "-"}\n" +
                $"TCP flags: {tcpFlags} {GetTcpFlagMeaning(int.Parse(tcpFlags))}\n" +
                $"TCP sequence: {tcpPacket?.SequenceNumber.ToString() ?? "-"}\n" +
                $"TCP acknowledgment: {tcpPacket?.AcknowledgmentNumber.ToString() ?? "-"}\n" +
                $"TCP window: {tcpPacket?.WindowSize.ToString() ?? "-"}\n" +
                $"TCP checksum: {tcpPacket?.Checksum.ToString() ?? "-"}\n" +
                $"Payload length: {tcpPacket?.PayloadData.Length.ToString() ?? "0"} bytes";

            packets.Add(new PcapPacketRow(
                packets.Count + 1,
                rawPacket.Timeval.Date.ToLocalTime(),
                tcpPacket != null ? "TCP" : ipPacket?.Protocol.ToString() ?? "Unknown",
                ipPacket?.SourceAddress.ToString() ?? "-",
                tcpPacket?.SourcePort.ToString() ?? "-",
                ipPacket?.DestinationAddress.ToString() ?? "-",
                tcpPacket?.DestinationPort.ToString() ?? "-",
                rawPacket.Data.Length,
                rawPacket.Data.Length > 0 ? tcpPacket?.Flags ?? 0 : 0,
                details,
                Convert.ToHexString(rawPacket.Data),
                payloadHex));
        }

        reader.Close();
        return packets;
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
            Directory.CreateDirectory(_captureDirectory);
            string fileName = $"traffic_{DateTime.Now:yyyyMMdd_HHmmss}.pcapng";
            _pcapNgFilePath = Path.Combine(_captureDirectory, fileName);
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

public sealed record PcapPacketRow(
    int Number,
    DateTime Timestamp,
    string Protocol,
    string SourceAddress,
    string SourcePort,
    string DestinationAddress,
    string DestinationPort,
    int Length,
    int Flags,
    string Details,
    string RawDataHex,
    string PayloadHex);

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