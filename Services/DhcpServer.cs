using System.Net;
using System.Net.Sockets;

namespace NetworkServer.Services;

public class DhcpServer
{
    private readonly ILogger<DhcpServer> _logger;
    private UdpClient? _udp;

    private readonly IPAddress _serverIp;
    private readonly IPAddress _subnetMask;
    private readonly IPAddress _gateway;
    private readonly IPAddress _dns;

    private readonly uint _poolStart = ToUInt32(IPAddress.Parse("192.168.10.100"));
    private readonly uint _poolEnd = ToUInt32(IPAddress.Parse("192.168.10.200"));

    private readonly Dictionary<string, IPAddress> _leases = new();

    public DhcpServer(ILogger<DhcpServer> logger, GatewayServer gateway)
    {
        _logger = logger;
        _serverIp = IPAddress.Parse(gateway.Options.Address);
        _subnetMask = IPAddress.Parse(gateway.Options.SubnetMask);
        _gateway = _serverIp;
        _dns = _serverIp;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        _udp = new UdpClient();
        _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _udp.Client.Bind(new IPEndPoint(IPAddress.Any, 67));
        _udp.EnableBroadcast = true;

        _logger.LogInformation("DHCP Server started on UDP :67");

        while (!cancellationToken.IsCancellationRequested)
        {
            var request = await _udp.ReceiveAsync(cancellationToken);
            try { await ProcessPacket(request.Buffer); }
            catch (Exception ex) { _logger.LogError(ex, "DHCP request error"); }
        }
    }

    private async Task ProcessPacket(byte[] packet)
    {
        if (packet.Length < 240 || packet[0] != 1) return;

        uint xid = ReadUInt32(packet, 4);
        var mac = packet.Skip(28).Take(16).ToArray();
        byte messageType = GetMessageType(packet);

        _logger.LogInformation("DHCP message {Type} from {Mac}", messageType, Convert.ToHexString(mac));

        if (messageType == 1) await SendOffer(xid, mac);
        else if (messageType == 3) await SendAck(xid, mac);
    }

    private async Task SendOffer(uint xid, byte[] mac)
    {
        var ip = GetLease(mac);
        await Send(BuildResponse(xid, mac, ip, 2));
        _logger.LogInformation("DHCP OFFER: {IP}", ip);
    }

    private async Task SendAck(uint xid, byte[] mac)
    {
        var ip = GetLease(mac);
        await Send(BuildResponse(xid, mac, ip, 5));
        _logger.LogInformation("DHCP ACK: {IP}", ip);
    }

    private IPAddress GetLease(byte[] mac)
    {
        string key = Convert.ToHexString(mac);

        if (_leases.TryGetValue(key, out var existing))
            return existing;

        for (uint i = _poolStart; i <= _poolEnd; i++)
        {
            var ip = FromUInt32(i);
            if (!_leases.Values.Contains(ip))
            {
                _leases[key] = ip;
                return ip;
            }
        }

        throw new InvalidOperationException("DHCP pool exhausted.");
    }

    private byte[] BuildResponse(uint xid, byte[] mac, IPAddress clientIp, byte messageType)
    {
        var buffer = new byte[576];

        buffer[0] = 2; buffer[1] = 1; buffer[2] = 6;
        WriteUInt32(buffer, 4, xid);
        clientIp.GetAddressBytes().CopyTo(buffer, 16);
        _serverIp.GetAddressBytes().CopyTo(buffer, 20);
        Array.Copy(mac, 0, buffer, 28, Math.Min(mac.Length, 16));

        buffer[236] = 99; buffer[237] = 130;
        buffer[238] = 83; buffer[239] = 99;

        using var ms = new MemoryStream(buffer);
        ms.Position = 240;

        WriteOption(ms, 53, [messageType]);
        WriteOption(ms, 1, _subnetMask.GetAddressBytes());
        WriteOption(ms, 3, _gateway.GetAddressBytes());
        WriteOption(ms, 6, _dns.GetAddressBytes());
        WriteOption(ms, 51, [0, 0, 14, 16]);
        WriteOption(ms, 54, _serverIp.GetAddressBytes());

        ms.WriteByte(255);
        return buffer;
    }

    private static void WriteOption(Stream stream, byte type, byte[] data)
    {
        stream.WriteByte(type);
        stream.WriteByte((byte)data.Length);
        stream.Write(data);
    }

    private async Task Send(byte[] packet)
    {
        await _udp!.SendAsync(packet, packet.Length,
            new IPEndPoint(IPAddress.Broadcast, 68));
    }

    private static byte GetMessageType(byte[] packet)
    {
        int i = 240;
        while (i < packet.Length)
        {
            byte option = packet[i++];
            if (option == 255) break;
            if (option == 0) continue;
            if (i >= packet.Length) break;

            byte length = packet[i++];
            if (option == 53 && length == 1) return packet[i];
            i += length;
        }
        return 0;
    }

    private static uint ToUInt32(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) |
               ((uint)b[2] << 8) | b[3];
    }

    private static IPAddress FromUInt32(uint value) =>
        new([
            (byte)(value >> 24), (byte)(value >> 16),
            (byte)(value >> 8), (byte)value
        ]);

    private static uint ReadUInt32(byte[] b, int o) =>
        ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) |
        ((uint)b[o + 2] << 8) | b[o + 3];

    private static void WriteUInt32(byte[] b, int o, uint value)
    {
        b[o] = (byte)(value >> 24);
        b[o + 1] = (byte)(value >> 16);
        b[o + 2] = (byte)(value >> 8);
        b[o + 3] = (byte)value;
    }

    public IReadOnlyDictionary<string, IPAddress> GetLeases() => _leases;
}
