using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace NetworkServer.Services;

public class DnsServer
{
    private readonly ILogger<DnsServer> _logger;
    private UdpClient? _udp;
    private readonly string _gateway;
    private string _upstreamDns;

    private readonly Dictionary<string, IPAddress> _records = new(StringComparer.OrdinalIgnoreCase);

    public DnsServer(IConfiguration configuration, ILogger<DnsServer> logger)
    {
        _logger = logger;
        _gateway = configuration["Gateway:Address"]
            ?? throw new InvalidOperationException("config.json: Gateway:Address is required.");
        _upstreamDns = configuration["Dns:UpstreamDns"]
            ?? throw new InvalidOperationException("config.json: Dns:UpstreamDns is required.");

        foreach (var record in configuration.GetSection("Dns:Records").GetChildren())
        {
            if (record.Value != null && (!IPAddress.TryParse(record.Value, out var address) || address.AddressFamily != AddressFamily.InterNetwork))
                throw new InvalidOperationException($"DNS A record for '{record.Key}' must be a valid IPv4 address.");

            if (record.Value != null && IPAddress.TryParse(record.Value, out var validAddress))
            {
                _records[record.Key] = validAddress;
            }
        }
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            _udp = new UdpClient(AddressFamily.InterNetwork);
            _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ExclusiveAddressUse, false);
            
            var gatewayAddress = IPAddress.Parse(_gateway);
            _udp.Client.Bind(new IPEndPoint(gatewayAddress, 53));

            _logger.LogInformation("DNS Server started on UDP "+_gateway+":53");
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AccessDenied)
        {
            _logger.LogError("Failed to bind to port 53. DNS server requires administrator privileges or port forwarding.");
            throw;
        }
        catch (SocketException ex)
        {
            _logger.LogError(ex, "Failed to bind DNS server to port 53");
            throw;
        }

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                var request = await _udp.ReceiveAsync(cancellationToken);
                _ = Task.Run(async () =>
                {
                    try
                    {
                        var response = await ProcessQueryAsync(request.Buffer);
                        if (response != null && response.Length > 0)
                            await _udp.SendAsync(response, response.Length, request.RemoteEndPoint);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogError(ex, "DNS query processing error");
                    }
                }, cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "DNS request receive error");
            }
        }
    }

    private async Task<byte[]> ProcessQueryAsync(byte[] request)
    {
        if (request.Length < 12) return [];

        int offset = 12;
        var labels = new List<string>();

        while (offset < request.Length && request[offset] != 0)
        {
            int length = request[offset++];
            if (offset + length > request.Length) return [];
            labels.Add(Encoding.ASCII.GetString(request, offset, length));
            offset += length;
        }

        if (offset + 5 > request.Length) return [];

        string domain = string.Join(".", labels);
        offset++; // NULL byte (0x00) dan o'tish

        ushort queryType = ReadUInt16(request, offset);
        offset += 2;
        ushort queryClass = ReadUInt16(request, offset);
        offset += 2; // Question section oxirgi offseti

        _logger.LogInformation("DNS query: {Domain} (Type: {Type})", domain, queryType);

        // 1. Agar domen o'zimizning static ro'yxatda bo'lsa (_records)
        if (queryType == 1 && queryClass == 1 && _records.TryGetValue(domain, out var ip))
        {
            _logger.LogInformation("Local record topildi: {Domain} -> {IP}", domain, ip);
            return BuildResponse(request, offset, ip);
        }

        // 2. Agar lokal bazada bo'lmasa, config.json dagi upstream DNS ga so'rov yuborish
        var upstreamResponse = await ForwardToUpstreamAsync(request);
        if (upstreamResponse != null && upstreamResponse.Length > 0)
        {
            return upstreamResponse;
        }

        // 3. Agar internetdan ham topilmasa, NXDomain qaytarish
        return BuildNxDomain(request, offset);
    }

    private async Task<byte[]?> ForwardToUpstreamAsync(byte[] request)
    {
        try
        {
            using var upstreamClient = new UdpClient();
            var upstreamEndpoint = new IPEndPoint(IPAddress.Parse(_upstreamDns), 53);
            
            await upstreamClient.SendAsync(request, request.Length, upstreamEndpoint);

            using var cts = new CancellationTokenSource(1500); // 1.5 sek timeout
            var result = await upstreamClient.ReceiveAsync(cts.Token);
            return result.Buffer;
        }
        catch
        {
            return null; // Timeout yoki Internet yo'qligi sababli
        }
    }

    private static byte[] BuildResponse(byte[] request, int questionEnd, IPAddress ip)
    {
        using var ms = new MemoryStream();

        ms.Write(request, 0, 2); // Transaction ID
        ms.WriteByte(0x84); ms.WriteByte(0x00); // Flags: Standard response, No error
        WriteUInt16(ms, 1); WriteUInt16(ms, 1); // 1 Question, 1 Answer
        WriteUInt16(ms, 0); WriteUInt16(ms, 0);

        // Question section (So'rov qismini nusxalash)
        ms.Write(request, 12, questionEnd - 12);

        // Answer Section
        ms.WriteByte(0xC0); ms.WriteByte(0x0C); // Pointer to Domain Name (offset 12)
        WriteUInt16(ms, 1); WriteUInt16(ms, 1); // Type A, Class IN

        ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(60); // TTL: 60s
        WriteUInt16(ms, 4); // Data length: 4 bytes (IPv4)
        ms.Write(ip.GetAddressBytes());

        return ms.ToArray();
    }

    private static byte[] BuildNxDomain(byte[] request, int questionEnd)
    {
        using var ms = new MemoryStream();

        ms.Write(request, 0, 2); // Transaction ID
        ms.WriteByte(0x84); ms.WriteByte(0x03); // Flags: Authoritative, NXDomain (Name Error)
        WriteUInt16(ms, 1); WriteUInt16(ms, 0); // 1 Question, 0 Answer
        WriteUInt16(ms, 0); WriteUInt16(ms, 0);

        if (questionEnd > 12 && questionEnd <= request.Length)
            ms.Write(request, 12, questionEnd - 12);

        return ms.ToArray();
    }

    private static ushort ReadUInt16(byte[] b, int o) =>
        (ushort)((b[o] << 8) | b[o + 1]);

    private static void WriteUInt16(Stream s, ushort value)
    {
        s.WriteByte((byte)(value >> 8));
        s.WriteByte((byte)value);
    }

    public void AddRecord(string domain, IPAddress ip) => _records[domain] = ip;

    public void ReplaceRecords(IReadOnlyDictionary<string, IPAddress> records)
    {
        _records.Clear();
        foreach (var record in records)
            _records[record.Key] = record.Value;
    }

    public void SetUpstreamDns(string upstreamDns)
    {
        if (!IPAddress.TryParse(upstreamDns, out var address) || address.AddressFamily != AddressFamily.InterNetwork)
            throw new InvalidOperationException("Upstream DNS must be a valid IPv4 address.");
        _upstreamDns = address.ToString();
    }

    public IReadOnlyDictionary<string, IPAddress> GetRecords() => _records;
}