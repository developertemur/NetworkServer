namespace NetworkServer.Models;

public sealed record NetworkInterfaceViewModel(
    string Name,
    string Description,
    string Type,
    string Status,
    string MacAddress,
    string Speed,
    string Ipv4Addresses,
    string Ipv6Addresses,
    string Gateways,
    string? ProfileMode);

public sealed class InterfaceProfileInput
{
    public string InterfaceName { get; set; } = "";
    public string Mode { get; set; } = "automatic";
    public string Ipv4Address { get; set; } = "";
    public int PrefixLength { get; set; } = 24;
    public string Gateway { get; set; } = "";
    public string DnsServers { get; set; } = "";
    public string PppoeUsername { get; set; } = "";
    public string PppoePassword { get; set; } = "";
}

public sealed record InterfacesPageViewModel(
    IReadOnlyList<NetworkInterfaceViewModel> Interfaces,
    InterfaceProfileInput Profile,
    bool IsLinux);
