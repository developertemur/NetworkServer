# NetworkServer

ASP.NET Core MVC project containing:
- Custom DNS server (UDP 53)
- Custom DHCP server (UDP 67/68)
- Gateway configuration and network status service
- MVC dashboard

## Run

```bash
dotnet restore
dotnet run -- --set-admin
dotnet run
```

Use HTTPS for the management interface. The authentication cookie is marked
Secure and is intentionally not issued over plain HTTP. Configure Kestrel TLS
or put the application behind a trusted HTTPS reverse proxy.

## Important

DNS port 53 and DHCP port 67 require appropriate privileges and must not be occupied by another service.

Use an isolated test network/VLAN when testing DHCP. Do not run a second DHCP server on a production LAN.

## Administrator access

The dashboard requires authentication. Configure the initial admin by running
`dotnet run -- --set-admin` and following the hidden password prompts. This
writes a PBKDF2 hash to `config.json`; the application refuses to start while
the placeholder credentials remain. Protect the config file because it contains
the administrator's password hash and networking settings. The login endpoint
limits repeated failed attempts.

## DHCP reliability

DHCP leases are persisted to the `Dhcp.LeaseFile` path, expire according to
`Dhcp.LeaseSeconds`, and can be reserved by MAC address under
`Dhcp.Reservations`. Reservations can also be edited in the Gateway/DHCP page.

## Logs and diagnostics

Application logs are written to daily files in `Logging.Directory`; old files
are removed according to `Logging.RetentionDays`. The dashboard's Diagnostics
page checks LAN/WAN link state, gateway IP assignment, default route, forwarding,
NAT, pool use and configuration backups.

## Linux permissions

Do not expose the management UI to untrusted networks. The simplest setup uses
a dedicated service account and a narrowly scoped systemd capability policy
for network administration and privileged ports instead of running the whole
web application as root. Validate the exact capabilities and firewall policy
on the target distribution before enabling automatic Linux networking.

## Network defaults

The web dashboard reads and writes all application settings in `config.json`.
Gateway, DHCP, DNS, NAT, interface and reverse-proxy settings can be changed
from the dashboard. Reverse proxy changes take effect after restarting the
application.

## Network interfaces

The Interfaces page lists Linux network devices and can connect/disconnect them
or apply NetworkManager profiles immediately. It supports DHCP/automatic IPv4,
manual IPv4 with an optional gateway and DNS servers, and PPPoE. Install
NetworkManager and `nmcli`; the application needs permission to manage it.
Changing the interface used to reach the dashboard can interrupt the session.
PPPoE credentials are kept in `config.json` and are never displayed back in the
web page. On Linux, the application enforces owner-only permissions (`0600`)
on the config and its backup because they may contain credentials. Do not
commit a populated `config.json` to source control.

The dashboard also streams application logs in real time through the
`/Home/LogStream` server-sent events endpoint.

Server: 192.168.10.1/24
DHCP pool: 192.168.10.15 - 192.168.10.250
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

Automatic Linux network configuration requires root privileges in the current
implementation. It sets the LAN address when requested, applies IPv4 forwarding
and manages iptables forwarding/NAT rules. Install `iproute2` and `iptables`
first, verify the configured WAN/LAN interface names, and avoid exposing this
root-capable management service to untrusted networks.