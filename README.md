# NetworkServer

ASP.NET Core MVC project containing:
- Custom DNS server (UDP 53)
- Custom DHCP server (UDP 67/68)
- Gateway configuration and network status service
- MVC dashboard

## Run

```bash
dotnet restore
dotnet run
```

## Important

DNS port 53 and DHCP port 67 require appropriate privileges and must not be occupied by another service.

Use an isolated test network/VLAN when testing DHCP. Do not run a second DHCP server on a production LAN.

## Network defaults

The web dashboard reads and writes all application settings in `config.json`.
Gateway, DHCP, DNS, NAT, interface and reverse-proxy settings can be changed
from the dashboard. Reverse proxy changes take effect after restarting the
application.

The dashboard also streams application logs in real time through the
`/Home/LogStream` server-sent events endpoint.

Server: 192.168.10.1/24
DHCP pool: 192.168.10.100 - 192.168.10.200
Gateway: 192.168.10.1
DNS: 192.168.10.1

DNS A records are configured in `config.json` under `Dns:Records`:

```json
"Dns": {
	"Records": {
		"example.local": "192.168.10.1",
		"api.example.local": "192.168.10.1"
	}
}
```

## Domain-based web servers

DNS sends all three domains to the gateway address. YARP then forwards each
domain to its own web server:

- `example.local` -> `192.168.10.10:5000`
- `www.example.local` -> `192.168.10.20:5000`
- `api.example.local` -> `192.168.10.30:5000`

Change the `ReverseProxy.Clusters` destination addresses for your actual
servers. Requests must use the domain name in the URL so the HTTP `Host`
header selects the correct backend.

## Gateway

Gateway settings are configured in `config.json` under `Gateway`. The
`GatewayServer` validates the address and subnet, logs network status at
startup, and exposes the status on the MVC dashboard. DHCP uses these same
settings when it advertises the default gateway and DNS server.

For real internet sharing on Linux, set `ConfigureLinuxNetworking` and
`EnableIpForwarding` to `true`, then set the actual WAN and LAN interface names:

```json
"Gateway": {
	"Address": "192.168.10.1",
	"SubnetMask": "255.255.255.0",
	"EnableIpForwarding": true,
	"ConfigureLinuxNetworking": true,
	"WanInterface": "eth0",
	"LanInterface": "eth1"
}
```

Run the application as root. The gateway configures the LAN address, enables
IPv4 forwarding, and adds idempotent `iptables` forwarding and MASQUERADE
rules. Install `iproute2` and `iptables` first, and ensure the WAN interface
already has internet access.

