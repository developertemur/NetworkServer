using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Collections.Concurrent;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace NetworkServer.Services;

public class DnsServer
{
    private readonly ILogger<DnsServer> _logger;
    private UdpClient? _udp;
    private readonly string _gateway;
    private string _upstreamDns;

    private readonly object _recordsLock = new();
    private readonly Dictionary<string, IPAddress> _records = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _querySlots = new(128, 128);
    private readonly ConcurrentDictionary<string, CachedDnsResponse> _cache = new(StringComparer.Ordinal);
    private readonly bool _cacheEnabled;
    private readonly int _maximumCacheEntries;
    public bool IsRunning { get; private set; }

    public DnsServer(IConfiguration configuration, ILogger<DnsServer> logger)
    {
        _logger = logger;
        _gateway = configuration["Gateway:Address"]
            ?? throw new InvalidOperationException("config.json: Gateway:Address is required.");
        _upstreamDns = configuration["Dns:UpstreamDns"]
            ?? throw new InvalidOperationException("config.json: Dns:UpstreamDns is required.");
        if (!IPAddress.TryParse(_upstreamDns, out var upstream) || upstream.AddressFamily != AddressFamily.InterNetwork)
            throw new InvalidOperationException("config.json: Dns:UpstreamDns must be a valid IPv4 address.");
        _cacheEnabled = configuration.GetValue<bool?>("Dns:CacheEnabled")
            ?? throw new InvalidOperationException("config.json: Dns:CacheEnabled is required.");
        _maximumCacheEntries = configuration.GetValue<int?>("Dns:MaximumCacheEntries")
            ?? throw new InvalidOperationException("config.json: Dns:MaximumCacheEntries is required.");
        if (_maximumCacheEntries is < 1 or > 100_000)
            throw new InvalidOperationException("Dns:MaximumCacheEntries 1 dan 100000 gacha bo'lishi kerak.");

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
            IsRunning = true;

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

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    var request = await _udp.ReceiveAsync(cancellationToken);
                    if (!_querySlots.Wait(0))
                    {
                        _logger.LogWarning("DNS request concurrency limit reached; dropping request from {RemoteEndPoint}", request.RemoteEndPoint);
                        continue;
                    }

                    _ = ProcessRequestAsync(request, cancellationToken);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "DNS request receive error");
                }
            }
        }
        finally
        {
            IsRunning = false;
            _udp?.Dispose();
            _udp = null;
        }
    }

    private async Task ProcessRequestAsync(UdpReceiveResult request, CancellationToken cancellationToken)
    {
        try
        {
            var response = await ProcessQueryAsync(request.Buffer);
            if (response.Length > 0 && _udp is not null)
                await _udp.SendAsync(response, request.RemoteEndPoint, cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "DNS query processing error from {RemoteEndPoint}", request.RemoteEndPoint);
        }
        finally
        {
            _querySlots.Release();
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
        var cacheKey = Convert.ToHexString(request.AsSpan(2, offset - 2));

        if (_cacheEnabled && TryReadCachedResponse(cacheKey, request, out var cachedResponse))
            return cachedResponse;

        _logger.LogInformation("DNS query: {Domain} (Type: {Type})", domain, queryType);

        // 1. Agar domen o'zimizning static ro'yxatda bo'lsa (_records)
        IPAddress? ip;
        lock (_recordsLock)
            _records.TryGetValue(domain, out ip);
        if (queryType == 1 && queryClass == 1 && ip is not null)
        {
            _logger.LogInformation("Local record topildi: {Domain} -> {IP}", domain, ip);
            var localResponse = BuildResponse(request, offset, ip);
            CacheResponse(cacheKey, localResponse);
            return localResponse;
        }

        // 2. Agar lokal bazada bo'lmasa, config.json dagi upstream DNS ga so'rov yuborish
        var upstreamResponse = await ForwardToUpstreamAsync(request);
        if (upstreamResponse != null && upstreamResponse.Length > 0)
        {
            CacheResponse(cacheKey, upstreamResponse);
            return upstreamResponse;
        }

        return BuildErrorResponse(request, offset, 2);
    }

    private bool TryReadCachedResponse(string key, byte[] request, out byte[] response)
    {
        response = [];
        if (!_cache.TryGetValue(key, out var cached))
            return false;

        if (cached.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            _cache.TryRemove(key, out _);
            return false;
        }

        response = cached.Response.ToArray();
        DecreaseResponseTtls(response, (uint)Math.Max(0, (DateTimeOffset.UtcNow - cached.StoredAt).TotalSeconds));
        response[0] = request[0];
        response[1] = request[1];
        return true;
    }

    private void CacheResponse(string key, byte[] response)
    {
        if (!_cacheEnabled || response.Length < 12 ||
            !TryGetPositiveResponseTtl(response, out var ttl) ||
            ttl <= 0)
            return;

        foreach (var expired in _cache.Where(entry => entry.Value.ExpiresAt <= DateTimeOffset.UtcNow)
                     .Select(entry => entry.Key)
                     .ToArray())
            _cache.TryRemove(expired, out _);

        if (_cache.Count >= _maximumCacheEntries)
            return;

        var now = DateTimeOffset.UtcNow;
        _cache[key] = new CachedDnsResponse(response.ToArray(), now, now.AddSeconds(ttl));
    }

    private static bool TryGetPositiveResponseTtl(byte[] response, out uint ttl)
    {
        ttl = 0;
        if (response.Length < 12 || (response[2] & 0x80) == 0 ||
            (response[2] & 0x02) != 0 || (response[3] & 0x0f) != 0)
            return false;

        int questionCount = ReadUInt16(response, 4);
        int answerCount = ReadUInt16(response, 6);
        int authorityCount = ReadUInt16(response, 8);
        int additionalCount = ReadUInt16(response, 10);
        if (answerCount == 0)
            return false;

        int offset = 12;
        for (int i = 0; i < questionCount; i++)
        {
            if (!TrySkipDnsName(response, ref offset) || offset + 4 > response.Length)
                return false;
            offset += 4;
        }

        uint minimumTtl = uint.MaxValue;
        for (int i = 0; i < answerCount + authorityCount + additionalCount; i++)
        {
            if (!TrySkipDnsName(response, ref offset) || offset + 10 > response.Length)
                return false;
            offset += 4;
            uint recordTtl = ((uint)response[offset] << 24) |
                ((uint)response[offset + 1] << 16) |
                ((uint)response[offset + 2] << 8) |
                response[offset + 3];
            int dataLength = ReadUInt16(response, offset + 4);
            offset += 6;
            if (dataLength > response.Length - offset)
                return false;
            offset += dataLength;
            minimumTtl = Math.Min(minimumTtl, recordTtl);
        }

        ttl = Math.Min(minimumTtl, 3600);
        return ttl > 0;
    }

    private static void DecreaseResponseTtls(byte[] response, uint elapsedSeconds)
    {
        if (response.Length < 12)
            return;

        int questionCount = ReadUInt16(response, 4);
        int resourceRecordCount = ReadUInt16(response, 6) +
            ReadUInt16(response, 8) +
            ReadUInt16(response, 10);
        int offset = 12;
        for (int i = 0; i < questionCount; i++)
        {
            if (!TrySkipDnsName(response, ref offset) || offset + 4 > response.Length)
                return;
            offset += 4;
        }

        for (int i = 0; i < resourceRecordCount; i++)
        {
            if (!TrySkipDnsName(response, ref offset) || offset + 10 > response.Length)
                return;
            offset += 4;
            uint ttl = ((uint)response[offset] << 24) |
                ((uint)response[offset + 1] << 16) |
                ((uint)response[offset + 2] << 8) |
                response[offset + 3];
            ttl = ttl > elapsedSeconds ? ttl - elapsedSeconds : 0;
            response[offset] = (byte)(ttl >> 24);
            response[offset + 1] = (byte)(ttl >> 16);
            response[offset + 2] = (byte)(ttl >> 8);
            response[offset + 3] = (byte)ttl;
            int dataLength = ReadUInt16(response, offset + 4);
            offset += 6;
            if (dataLength > response.Length - offset)
                return;
            offset += dataLength;
        }
    }

    private static bool TrySkipDnsName(byte[] message, ref int offset)
    {
        while (offset < message.Length)
        {
            byte length = message[offset++];
            if (length == 0)
                return true;
            if ((length & 0xc0) == 0xc0)
            {
                if (offset >= message.Length)
                    return false;
                offset++;
                return true;
            }
            if ((length & 0xc0) != 0 || length > message.Length - offset)
                return false;
            offset += length;
        }

        return false;
    }

    private async Task<byte[]?> ForwardToUpstreamAsync(byte[] request)
    {
        try
        {
            using var upstreamClient = new UdpClient(AddressFamily.InterNetwork);
            var upstreamEndpoint = new IPEndPoint(IPAddress.Parse(_upstreamDns), 53);
            
            await upstreamClient.SendAsync(request, request.Length, upstreamEndpoint);

            using var cts = new CancellationTokenSource(1500); // 1.5 sek timeout
            var result = await upstreamClient.ReceiveAsync(cts.Token);
            if (!result.RemoteEndPoint.Equals(upstreamEndpoint) ||
                result.Buffer.Length < 2 ||
                result.Buffer[0] != request[0] ||
                result.Buffer[1] != request[1])
            {
                _logger.LogWarning("Ignored mismatched DNS response from {RemoteEndPoint}.", result.RemoteEndPoint);
                return null;
            }
            if (result.Buffer.Length >= 4 && (result.Buffer[2] & 0x02) != 0)
                return await ForwardToUpstreamTcpAsync(request, upstreamEndpoint, cts.Token);
            return result.Buffer;
        }
        catch (OperationCanceledException ex)
        {
            _logger.LogWarning(ex, "Upstream DNS request timed out.");
            return null;
        }
        catch (SocketException ex)
        {
            _logger.LogWarning(ex, "Upstream DNS request failed.");
            return null;
        }
        catch (IOException ex)
        {
            _logger.LogWarning(ex, "Upstream DNS TCP fallback failed.");
            return null;
        }
    }

    private static async Task<byte[]?> ForwardToUpstreamTcpAsync(
        byte[] request,
        IPEndPoint upstream,
        CancellationToken cancellationToken)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(upstream.Address, upstream.Port, cancellationToken);
        await using var stream = client.GetStream();
        var length = new byte[] { (byte)(request.Length >> 8), (byte)request.Length };
        await stream.WriteAsync(length, cancellationToken);
        await stream.WriteAsync(request, cancellationToken);

        var responseLength = new byte[2];
        await stream.ReadExactlyAsync(responseLength, cancellationToken);
        int responseSize = (responseLength[0] << 8) | responseLength[1];
        if (responseSize < 12)
            throw new InvalidDataException("Upstream DNS returned an invalid TCP response.");

        var response = new byte[responseSize];
        await stream.ReadExactlyAsync(response, cancellationToken);
        return response;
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

    private static byte[] BuildErrorResponse(byte[] request, int questionEnd, byte responseCode)
    {
        if (request.Length < 12)
            return [];

        byte[] response = new byte[Math.Min(request.Length, questionEnd)];
        Array.Copy(request, response, response.Length);
        response[2] = (byte)((request[2] & 0x01) | 0x80);
        response[3] = (byte)(0x80 | (request[3] & 0x70) | (responseCode & 0x0f));
        response[6] = 0;
        response[7] = 0;
        response[8] = 0;
        response[9] = 0;
        response[10] = 0;
        response[11] = 0;
        return response;
    }

    private static ushort ReadUInt16(byte[] b, int o) =>
        (ushort)((b[o] << 8) | b[o + 1]);

    private static void WriteUInt16(Stream s, ushort value)
    {
        s.WriteByte((byte)(value >> 8));
        s.WriteByte((byte)value);
    }

    public void AddRecord(string domain, IPAddress ip)
    {
        lock (_recordsLock)
            _records[domain] = ip;
    }

    public void ReplaceRecords(IReadOnlyDictionary<string, IPAddress> records)
    {
        lock (_recordsLock)
        {
            _records.Clear();
            foreach (var record in records)
                _records[record.Key] = record.Value;
        }
        _cache.Clear();
    }

    public void SetUpstreamDns(string upstreamDns)
    {
        if (!IPAddress.TryParse(upstreamDns, out var address) || address.AddressFamily != AddressFamily.InterNetwork)
            throw new InvalidOperationException("Upstream DNS must be a valid IPv4 address.");
        _upstreamDns = address.ToString();
        _cache.Clear();
    }

    public IReadOnlyDictionary<string, IPAddress> GetRecords()
    {
        lock (_recordsLock)
            return new Dictionary<string, IPAddress>(_records, StringComparer.OrdinalIgnoreCase);
    }

    private sealed record CachedDnsResponse(
        byte[] Response,
        DateTimeOffset StoredAt,
        DateTimeOffset ExpiresAt);
}