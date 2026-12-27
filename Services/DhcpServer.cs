using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;

namespace NetworkServer.Services;

public class DhcpServer
{
    private readonly ILogger<DhcpServer> _logger;
    private UdpClient? _udp;

    private IPAddress _serverIp;
    private IPAddress _subnetMask;
    private IPAddress _gateway;
    private IPAddress _dns;

    private uint _poolStart;
    private uint _poolEnd;

    private readonly Dictionary<string, IPAddress> _leases = new();
    private readonly Dictionary<string, IPAddress> _offers = new();

    public DhcpServer(ILogger<DhcpServer> logger, GatewayServer gateway)
    {
        _logger = logger;
        _serverIp = IPAddress.Parse(gateway.Options.Address);
        _subnetMask = IPAddress.Parse(gateway.Options.SubnetMask);
        _poolStart = ToUInt32(IPAddress.Parse(gateway.Options.PoolStart));
        _poolEnd = ToUInt32(IPAddress.Parse(gateway.Options.PoolEnd));
        _gateway = _serverIp;
        _dns = _serverIp;
    }

    public void UpdateOptions(GatewayOptions options)
    {
        _serverIp = IPAddress.Parse(options.Address);
        _subnetMask = IPAddress.Parse(options.SubnetMask);
        _poolStart = ToUInt32(IPAddress.Parse(options.PoolStart));
        _poolEnd = ToUInt32(IPAddress.Parse(options.PoolEnd));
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
            try 
            { 
                await ProcessPacket(request.Buffer, request.RemoteEndPoint); 
            }
            catch (Exception ex) 
            { 
                _logger.LogError(ex, "DHCP request error"); 
            }
        }
    }

    private async Task ProcessPacket(byte[] packet, IPEndPoint remoteEndPoint)
    {
        // Standart DHCP paket minimal 240 bayt bo'ladi va BootRequest (1) bo'lishi kerak
        if (packet.Length < 240 || packet[0] != 1) return;

        // 1. Transaction ID (xid) baytlarini xuddi o'zidek olish (4 bayt)
        byte[] xidBytes = new byte[4];
        Array.Copy(packet, 4, xidBytes, 0, 4);

        // 2. MAC address uzunligi packet[2] (hlen) dan olinadi (Ethernet uchun 6 bayt)
        byte hlen = packet[2];
        if (hlen == 0 || hlen > 16) hlen = 6;

        byte[] mac = new byte[hlen];
        Array.Copy(packet, 28, mac, 0, hlen);

        byte messageType = GetMessageType(packet);

        string macAddress = Convert.ToHexString(mac);
        _logger.LogInformation(
            "DHCP message {Type} from MAC {Mac}, source {Source}",
            messageType,
            macAddress,
            remoteEndPoint);

        if (messageType == 1)      // DISCOVER -> OFFER (2)
        {
            await SendOffer(xidBytes, mac);
        }
        else if (messageType == 3) // REQUEST -> ACK (5)
        {
            var selectedServer = GetOption(packet, 54);
            if (selectedServer is { Length: 4 } && !selectedServer.SequenceEqual(_serverIp.GetAddressBytes()))
            {
                _logger.LogInformation(
                    "DHCP REQUEST from MAC {Mac} selected server {Server}; ignoring because this server is {OurServer}.",
                    macAddress,
                    new IPAddress(selectedServer),
                    _serverIp);
                _offers.Remove(macAddress);
                return;
            }

            await SendAck(xidBytes, mac);
        }
    }

    private async Task SendOffer(byte[] xidBytes, byte[] mac)
    {
        string key = Convert.ToHexString(mac);
        var ip = GetOffer(mac);
        if (await Send(BuildResponse(xidBytes, mac, ip, 2)))
            _logger.LogInformation("DHCP OFFER: {IP} to MAC {Mac}", ip, Convert.ToHexString(mac));
        else
            _offers.Remove(key);
    }

    private async Task SendAck(byte[] xidBytes, byte[] mac)
    {
        string key = Convert.ToHexString(mac);
        var ip = GetOffer(mac);
        if (await Send(BuildResponse(xidBytes, mac, ip, 5)))
        {
            _leases[key] = ip;
            _offers.Remove(key);
            _logger.LogInformation("DHCP ACK: {IP} to MAC {Mac}", ip, Convert.ToHexString(mac));
        }
    }

    private IPAddress GetOffer(byte[] mac)
    {
        string key = Convert.ToHexString(mac);

        if (_leases.TryGetValue(key, out var existing))
            return existing;
        if (_offers.TryGetValue(key, out existing))
            return existing;

        for (uint i = _poolStart; i <= _poolEnd; i++)
        {
            var ip = FromUInt32(i);
            if (!_leases.Values.Contains(ip) && !_offers.Values.Contains(ip))
            {
                _offers[key] = ip;
                return ip;
            }
        }

        throw new InvalidOperationException("DHCP pool exhausted.");
    }

    private byte[] BuildResponse(byte[] xidBytes, byte[] mac, IPAddress clientIp, byte messageType)
    {
        var response = new byte[300];

        response[0] = 2;               // BootReply
        response[1] = 1;               // Ethernet
        response[2] = (byte)mac.Length; // 6 bayt
        response[3] = 0;               // Hops

        // Transaction ID (xid)
        Array.Copy(xidBytes, 0, response, 4, 4);

        // Flags: Broadcast (0x8000) - Windows 10 uchun shart
        response[10] = 0x80;
        response[11] = 0x00;

        // Your (Client) IP Address (yiaddr)
        Array.Copy(clientIp.GetAddressBytes(), 0, response, 16, 4);

        // Server IP Address (siaddr)
        Array.Copy(_serverIp.GetAddressBytes(), 0, response, 20, 4);

        // Client Hardware Address (chaddr)
        Array.Copy(mac, 0, response, 28, mac.Length);

        // Magic Cookie (99.130.83.99)
        response[236] = 99;
        response[237] = 130;
        response[238] = 83;
        response[239] = 99;

        int idx = 240;

        // Option 53: DHCP Message Type
        response[idx++] = 53;
        response[idx++] = 1;
        response[idx++] = messageType;

        // Option 54: Server Identifier
        response[idx++] = 54;
        response[idx++] = 4;
        Array.Copy(_serverIp.GetAddressBytes(), 0, response, idx, 4);
        idx += 4;

        // Option 51: Lease Time (86400 sekund = 1 kun)
        response[idx++] = 51;
        response[idx++] = 4;
        response[idx++] = 0; response[idx++] = 1; response[idx++] = 0x51; response[idx++] = 0x80;

        // Option 1: Subnet Mask
        response[idx++] = 1;
        response[idx++] = 4;
        Array.Copy(_subnetMask.GetAddressBytes(), 0, response, idx, 4);
        idx += 4;

        // Option 3: Gateway / Router
        response[idx++] = 3;
        response[idx++] = 4;
        Array.Copy(_gateway.GetAddressBytes(), 0, response, idx, 4);
        idx += 4;

        // Option 6: DNS Server
        response[idx++] = 6;
        response[idx++] = 4;
        Array.Copy(_dns.GetAddressBytes(), 0, response, idx, 4);
        idx += 4;

        // Option 255: End
        response[idx++] = 255;

        // Faqat shakllangan hajm bo'yicha nusxalash
        byte[] finalPacket = new byte[idx];
        Array.Copy(response, 0, finalPacket, 0, idx);

        return finalPacket;
    }

    private async Task<bool> Send(byte[] packet)
    {
        try
        {
            using var sendSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            sendSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            sendSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.Broadcast, true);

            // Socket faqat ko'rsatilgan server IP ga bog'lanadi
            sendSocket.Bind(new IPEndPoint(_serverIp, 67));

            var endpoint = new IPEndPoint(IPAddress.Broadcast, 68);
            await sendSocket.SendToAsync(packet, SocketFlags.None, endpoint);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "DHCP Send error");
            return false;
        }
    }

    private static byte GetMessageType(byte[] packet)
    {
        var value = GetOption(packet, 53);
        return value is { Length: 1 } ? value[0] : (byte)0;
    }

    private static byte[]? GetOption(byte[] packet, byte requestedOption)
    {
        int offset = 240;
        while (offset < packet.Length)
        {
            byte option = packet[offset++];
            if (option == 255)
                return null;
            if (option == 0)
                continue;
            if (offset >= packet.Length)
                return null;

            int length = packet[offset++];
            if (length > packet.Length - offset)
                return null;
            if (option == requestedOption)
                return packet.AsSpan(offset, length).ToArray();

            offset += length;
        }

        return null;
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

    public IReadOnlyDictionary<string, IPAddress> GetLeases() => _leases;
}