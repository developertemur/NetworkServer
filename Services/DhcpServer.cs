using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace NetworkServer.Services;

public class DhcpServer
{
    private readonly ILogger<DhcpServer> _logger;
    private readonly object _leaseLock = new();
    private readonly SemaphoreSlim _leaseFileLock = new(1, 1);
    private readonly string _leaseFile;
    private readonly int _leaseSeconds;
    private UdpClient? _udp;

    private IPAddress _serverIp;
    private IPAddress _subnetMask;
    private IPAddress _gateway;
    private IPAddress _dns;

    private uint _poolStart;
    private uint _poolEnd;

    private readonly Dictionary<string, LeaseEntry> _leases = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, OfferEntry> _offers = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IPAddress> _reservations = new(StringComparer.OrdinalIgnoreCase);
    private static readonly JsonSerializerOptions LeaseJsonOptions = new() { WriteIndented = true };
    public string LeaseFilePath => _leaseFile;
    public bool IsRunning { get; private set; }

    public DhcpServer(
        ILogger<DhcpServer> logger,
        GatewayServer gateway,
        IConfiguration configuration,
        IWebHostEnvironment environment)
    {
        _logger = logger;
        _serverIp = IPAddress.Parse(gateway.Options.Address);
        _subnetMask = IPAddress.Parse(gateway.Options.SubnetMask);
        _poolStart = ToUInt32(IPAddress.Parse(gateway.Options.PoolStart));
        _poolEnd = ToUInt32(IPAddress.Parse(gateway.Options.PoolEnd));
        _gateway = _serverIp;
        _dns = _serverIp;

        _leaseSeconds = configuration.GetValue<int?>("Dhcp:LeaseSeconds")
            ?? throw new InvalidOperationException("config.json: Dhcp:LeaseSeconds is required.");
        if (_leaseSeconds < 60 || _leaseSeconds > 2_592_000)
            throw new InvalidOperationException("Dhcp:LeaseSeconds config.json da 60 dan 2592000 gacha bo'lishi kerak.");

        var leasePath = configuration["Dhcp:LeaseFile"];
        if (string.IsNullOrWhiteSpace(leasePath))
            throw new InvalidOperationException("config.json: Dhcp:LeaseFile is required.");
        _leaseFile = Path.GetFullPath(Path.Combine(environment.ContentRootPath, leasePath));
        LoadReservations(configuration.GetSection("Dhcp:Reservations"));
        LoadLeases();
    }

    public void UpdateOptions(GatewayOptions options)
    {
        GatewayServer.ValidateOptions(options);
        var serverIp = IPAddress.Parse(options.Address);
        var subnetMask = IPAddress.Parse(options.SubnetMask);
        uint poolStart = ToUInt32(IPAddress.Parse(options.PoolStart));
        uint poolEnd = ToUInt32(IPAddress.Parse(options.PoolEnd));
        lock (_leaseLock)
        {
            if (_reservations.Values.Any(address =>
                ToUInt32(address) < poolStart || ToUInt32(address) > poolEnd))
            throw new InvalidOperationException("Yangi DHCP pool mavjud reservation IP manzillarini o'z ichiga olishi kerak.");

            _serverIp = serverIp;
            _subnetMask = subnetMask;
            _poolStart = poolStart;
            _poolEnd = poolEnd;
            _gateway = _serverIp;
            _dns = _serverIp;
            RemoveInvalidLeases();
        }
    }

    public IReadOnlyDictionary<string, IPAddress> GetReservations()
    {
        lock (_leaseLock)
            return new Dictionary<string, IPAddress>(_reservations, StringComparer.OrdinalIgnoreCase);
    }

    public async Task UpdateReservationsAsync(
        string reservationsText,
        CancellationToken cancellationToken = default)
    {
        var parsed = new Dictionary<string, IPAddress>(StringComparer.OrdinalIgnoreCase);
        var reservedAddresses = new HashSet<IPAddress>();
        foreach (var line in reservationsText.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var separator = line.IndexOf('=');
            if (separator <= 0)
                throw new InvalidOperationException($"Noto'g'ri DHCP reservation qatori: {line}. Format: MAC=IP");

            var mac = NormalizeMac(line[..separator].Trim());
            if (!IPAddress.TryParse(line[(separator + 1)..].Trim(), out var address) ||
                address.AddressFamily != AddressFamily.InterNetwork ||
                !IsInPool(address) ||
                address.Equals(_serverIp))
                throw new InvalidOperationException($"DHCP reservation {mac} uchun IP pool ichidagi IPv4 bo'lishi kerak.");
            if (!parsed.TryAdd(mac, address) || !reservedAddresses.Add(address))
                throw new InvalidOperationException("DHCP reservation MAC yoki IP takrorlangan.");
        }

        lock (_leaseLock)
        {
            foreach (var reservation in parsed)
            {
                if (_leases.Any(lease => lease.Key != reservation.Key && lease.Value.Address.Equals(reservation.Value)))
                    throw new InvalidOperationException($"DHCP reservation IP {reservation.Value} boshqa client lease'i bilan band.");
            }

            _reservations.Clear();
            foreach (var item in parsed)
                _reservations[item.Key] = item.Value;
            foreach (var item in parsed)
                _leases.Remove(item.Key);
            RemoveInvalidLeases();
        }

        await SaveLeasesAsync(cancellationToken);
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        _udp = new UdpClient();
        _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _udp.Client.Bind(new IPEndPoint(IPAddress.Any, 67));
        _udp.EnableBroadcast = true;
        IsRunning = true;

        _logger.LogInformation("DHCP Server started on UDP :67");

        try
        {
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
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            IsRunning = false;
            _udp.Dispose();
            _udp = null;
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
        if (hlen != 6 || packet[1] != 1 ||
            !packet.AsSpan(236, 4).SequenceEqual(new byte[] { 99, 130, 83, 99 }))
            return;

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
                ReleaseOffer(macAddress);
                return;
            }

            await SendAck(xidBytes, mac, packet);
        }
    }

    private async Task SendOffer(byte[] xidBytes, byte[] mac)
    {
        string key = Convert.ToHexString(mac);
        var ip = GetOffer(mac);
        if (await Send(BuildResponse(xidBytes, mac, ip, 2)))
            _logger.LogInformation("DHCP OFFER: {IP} to MAC {Mac}", ip, Convert.ToHexString(mac));
        else
            ReleaseOffer(key);
    }

    private async Task SendAck(byte[] xidBytes, byte[] mac, byte[] requestPacket)
    {
        string key = Convert.ToHexString(mac);
        var ip = GetOffer(mac);
        var requestedAddress = GetOption(requestPacket, 50);
        if (requestedAddress is { Length: 4 })
        {
            var requestedIp = new IPAddress(requestedAddress);
            if (requestedIp.Equals(_serverIp) || !IsInPool(requestedIp) || !CanAssign(key, requestedIp))
            {
                _logger.LogWarning("DHCP REQUEST from {Mac} requested unavailable address {Address}.", key, requestedIp);
                await Send(BuildResponse(xidBytes, mac, IPAddress.Any, 6));
                ReleaseOffer(key);
                return;
            }

            ip = requestedIp;
        }

        if (await Send(BuildResponse(xidBytes, mac, ip, 5)))
        {
            lock (_leaseLock)
            {
                _leases[key] = new LeaseEntry(ip, DateTimeOffset.UtcNow.AddSeconds(_leaseSeconds));
                _offers.Remove(key);
            }
            await SaveLeasesAsync();
            _logger.LogInformation("DHCP ACK: {IP} to MAC {Mac}", ip, Convert.ToHexString(mac));
        }
    }

    private IPAddress GetOffer(byte[] mac)
    {
        string key = Convert.ToHexString(mac);
        lock (_leaseLock)
        {
            RemoveInvalidLeases();
            if (_reservations.TryGetValue(key, out var reserved))
                return reserved;
            if (_leases.TryGetValue(key, out var lease))
                return lease.Address;
            if (_offers.TryGetValue(key, out var offer))
                return offer.Address;

            for (uint i = _poolStart; ; i++)
            {
                var ip = FromUInt32(i);
                if (CanAssign(key, ip))
                {
                    _offers[key] = new OfferEntry(ip, DateTimeOffset.UtcNow.AddMinutes(2));
                    return ip;
                }
                if (i == _poolEnd)
                    break;
            }
        }

        throw new InvalidOperationException("DHCP pool exhausted.");
    }

    private bool CanAssign(string clientKey, IPAddress address)
    {
        lock (_leaseLock)
        {
            RemoveInvalidLeases();
            if (_reservations.TryGetValue(clientKey, out var reservation))
                return reservation.Equals(address);
            return !_reservations.Any(item => item.Key != clientKey && item.Value.Equals(address)) &&
                !_leases.Any(lease => lease.Key != clientKey && lease.Value.Address.Equals(address)) &&
                !_offers.Any(offer => offer.Key != clientKey && offer.Value.Address.Equals(address));
        }
    }

    private bool IsInPool(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
            return false;
        var value = ToUInt32(address);
        return value >= _poolStart && value <= _poolEnd;
    }

    private void ReleaseOffer(string clientKey)
    {
        lock (_leaseLock)
            _offers.Remove(clientKey);
    }

    private void RemoveInvalidLeases()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var key in _offers
                     .Where(offer => offer.Value.ExpiresAt <= now || !IsInPool(offer.Value.Address))
                     .Select(offer => offer.Key)
                     .ToArray())
            _offers.Remove(key);

        foreach (var key in _leases
                     .Where(lease => lease.Value.ExpiresAt <= now || !IsInPool(lease.Value.Address))
                     .Select(lease => lease.Key)
                     .ToArray())
            _leases.Remove(key);
    }

    private void LoadReservations(IConfigurationSection section)
    {
        var reservedAddresses = new HashSet<IPAddress>();
        foreach (var item in section.GetChildren())
        {
            var mac = NormalizeMac(item.Key);
            if (!IPAddress.TryParse(item.Value, out var address) ||
                address.AddressFamily != AddressFamily.InterNetwork ||
                !IsInPool(address) ||
                address.Equals(_serverIp) ||
                !reservedAddresses.Add(address))
                throw new InvalidOperationException($"Dhcp:Reservations:{item.Key} config.json da pool ichidagi IPv4 bo'lishi kerak.");
            if (!_reservations.TryAdd(mac, address))
                throw new InvalidOperationException($"DHCP reservation MAC takrorlangan: {mac}.");
        }
    }

    private void LoadLeases()
    {
        if (!File.Exists(_leaseFile))
            return;

        var saved = JsonSerializer.Deserialize<Dictionary<string, PersistedLease>>(File.ReadAllText(_leaseFile))
            ?? new Dictionary<string, PersistedLease>();
        var loadedAddresses = new HashSet<IPAddress>();
        foreach (var (mac, lease) in saved)
        {
            var key = NormalizeMac(mac);
            if (DateTimeOffset.TryParse(lease.ExpiresAt, out var expiry) &&
                expiry > DateTimeOffset.UtcNow &&
                IPAddress.TryParse(lease.Address, out var address) &&
                IsInPool(address) &&
                !_reservations.ContainsKey(key) &&
                !_reservations.Values.Contains(address) &&
                loadedAddresses.Add(address))
            {
                _leases[key] = new LeaseEntry(address, expiry);
            }
        }
        RemoveInvalidLeases();
    }

    private async Task SaveLeasesAsync(CancellationToken cancellationToken = default)
    {
        await _leaseFileLock.WaitAsync(cancellationToken);
        try
        {
            Dictionary<string, PersistedLease> snapshot;
            lock (_leaseLock)
            {
                RemoveInvalidLeases();
                snapshot = _leases.ToDictionary(
                    lease => lease.Key,
                    lease => new PersistedLease(lease.Value.Address.ToString(), lease.Value.ExpiresAt.ToString("O")),
                    StringComparer.OrdinalIgnoreCase);
            }

            Directory.CreateDirectory(Path.GetDirectoryName(_leaseFile)!);
            var tempPath = _leaseFile + ".tmp";
            await using (var stream = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                await JsonSerializer.SerializeAsync(stream, snapshot, LeaseJsonOptions, cancellationToken);
                await stream.FlushAsync(cancellationToken);
            }
            File.Move(tempPath, _leaseFile, true);
        }
        finally
        {
            _leaseFileLock.Release();
        }
    }

    private static string NormalizeMac(string value)
    {
        var normalized = new string(value.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        if (normalized.Length != 12)
            throw new InvalidOperationException($"DHCP MAC manzili noto'g'ri: {value}.");
        return normalized;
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

        if (messageType != 6)
        {
            // Option 51: Lease Time
            response[idx++] = 51;
            response[idx++] = 4;
            response[idx++] = (byte)(_leaseSeconds >> 24);
            response[idx++] = (byte)(_leaseSeconds >> 16);
            response[idx++] = (byte)(_leaseSeconds >> 8);
            response[idx++] = (byte)_leaseSeconds;

            response[idx++] = 1;
            response[idx++] = 4;
            Array.Copy(_subnetMask.GetAddressBytes(), 0, response, idx, 4);
            idx += 4;

            response[idx++] = 3;
            response[idx++] = 4;
            Array.Copy(_gateway.GetAddressBytes(), 0, response, idx, 4);
            idx += 4;

            response[idx++] = 6;
            response[idx++] = 4;
            Array.Copy(_dns.GetAddressBytes(), 0, response, idx, 4);
            idx += 4;
        }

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

    public IReadOnlyDictionary<string, IPAddress> GetLeases()
    {
        lock (_leaseLock)
        {
            RemoveInvalidLeases();
            var result = _leases.ToDictionary(item => item.Key, item => item.Value.Address, StringComparer.OrdinalIgnoreCase);
            foreach (var reservation in _reservations)
                result.TryAdd(reservation.Key, reservation.Value);
            return result;
        }
    }

    private sealed record LeaseEntry(IPAddress Address, DateTimeOffset ExpiresAt);
    private sealed record OfferEntry(IPAddress Address, DateTimeOffset ExpiresAt);
    private sealed record PersistedLease(string Address, string ExpiresAt);
}