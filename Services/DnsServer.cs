using System.Net;
using System.Net.Sockets;
using System.Text;

namespace NetworkServer.Services;

public class DnsServer
{
    private readonly ILogger<DnsServer> _logger;
    private UdpClient? _udp;

    private readonly Dictionary<string, IPAddress> _records = new(StringComparer.OrdinalIgnoreCase);

    public DnsServer(IConfiguration configuration, ILogger<DnsServer> logger)
    {
        _logger = logger;

        foreach (var record in configuration.GetSection("Dns:Records").GetChildren())
        {
            if (!IPAddress.TryParse(record.Value, out var address) || address.AddressFamily != AddressFamily.InterNetwork)
                throw new InvalidOperationException($"DNS A record for '{record.Key}' must be a valid IPv4 address.");

            _records[record.Key] = address;
        }
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            _udp = new UdpClient(AddressFamily.InterNetwork);
            _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ExclusiveAddressUse, false);
            
            // Bind to the gateway address specifically
            var gatewayAddress = IPAddress.Parse("192.168.10.1");
            _udp.Client.Bind(new IPEndPoint(gatewayAddress, 53));

            _logger.LogInformation("DNS Server started on UDP 192.168.10.1:53");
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
            var request = await _udp.ReceiveAsync(cancellationToken);
            try
            {
                var response = ProcessQuery(request.Buffer);
                if (response.Length > 0)
                    await _udp.SendAsync(response, request.RemoteEndPoint);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "DNS request error");
            }
        }
    }

    private byte[] ProcessQuery(byte[] request)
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
        offset++;

        ushort queryType = ReadUInt16(request, offset);
        offset += 2;
        ushort queryClass = ReadUInt16(request, offset);

        _logger.LogInformation("DNS query: {Domain}", domain);

        if (queryType != 1 || queryClass != 1 ||
            !_records.TryGetValue(domain, out var ip))
            return BuildNxDomain(request);

        return BuildResponse(request, offset, ip);
    }

    private static byte[] BuildResponse(byte[] request, int questionEnd, IPAddress ip)
    {
        using var ms = new MemoryStream();

        ms.Write(request, 0, 2);
        ms.WriteByte(0x84); ms.WriteByte(0x00);
        WriteUInt16(ms, 1); WriteUInt16(ms, 1);
        WriteUInt16(ms, 0); WriteUInt16(ms, 0);

        ms.Write(request, 12, questionEnd - 12);

        ms.WriteByte(0xC0); ms.WriteByte(0x0C);
        WriteUInt16(ms, 1); WriteUInt16(ms, 1);

        ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(60);
        WriteUInt16(ms, 4);
        ms.Write(ip.GetAddressBytes());

        return ms.ToArray();
    }

    private static byte[] BuildNxDomain(byte[] request)
    {
        using var ms = new MemoryStream();

        ms.Write(request, 0, 2);
        ms.WriteByte(0x84); ms.WriteByte(0x03);
        WriteUInt16(ms, 1); WriteUInt16(ms, 0);
        WriteUInt16(ms, 0); WriteUInt16(ms, 0);

        if (request.Length > 12)
            ms.Write(request, 12, request.Length - 12);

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

    public IReadOnlyDictionary<string, IPAddress> GetRecords() => _records;
}
