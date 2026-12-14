# Device identification

Phones, tablets and many laptops connect with a **private (randomized) MAC address**. Such an address has no
manufacturer prefix, so the MAC lookup finds no vendor, and these devices rarely answer NetBIOS, SNMP or SSDP.
Net Sentry therefore asks several other sources and combines what they say. Each device page has an
**Identification** card listing every source, what it reported and when.

| Source | What it gives | Needs | Setting |
|---|---|---|---|
| Home Assistant | names you gave devices in HA | HA integration | `home_assistant` |
| Router client list | names you gave devices in the router, hostnames | router login; see [routers](routers.md) | `routers` |
| WS-Discovery | Windows computer names; printer, scanner and camera models | UDP 3702 multicast | `identification.wsd` |
| mDNS, asked directly | `.local` name, Apple model (e.g. `iPhone15,2` → iPhone), services | UDP 5353 | `identification.mdns_unicast` |
| DHCP requests | hostname, OS (e.g. "Android 14", "Windows", Apple) | root or `CAP_NET_BIND_SERVICE`, UDP 67 | `identification.dhcp_listen` |
| NetBIOS | Windows/Samba names | UDP 137 | `scan.netbios_enabled` |
| LLMNR | Windows names, also with NetBIOS off | UDP 5355 | `identification.llmnr` |
| Reverse DNS | names the router registered for its DHCP clients (e.g. `pixel-7.fritz.box`) | UDP 53 to the router | `identification.router_dns` |
| Open TCP ports | device kind, e.g. 62078 → iPhone/iPad, 8009 → Google Cast, 9100 → printer | port scanning enabled | `port_scan` |
| Ping TTL | OS family: 64 Linux/Android/Apple, 128 Windows, 255 network gear; router hops | ping enabled | `scan.network_ping_enabled` |

**How the results are combined.** For each detail the most trusted source that reported it wins, in the order of
the table: names a person typed (Home Assistant, router) beat names devices report about themselves. Evidence is
kept per source, so a name learned once (for example from a DHCP request when the phone joined) stays after the
source goes quiet. The vendor is only filled in when the MAC lookup found none, and the category only while it is
"Unknown"; whitelist names and categories are never overwritten. The table's Vendor column shows the OS guess in
italics when no vendor is known.

**Network load.** Devices are asked (DNS, mDNS, LLMNR, WS-Discovery) at most every `reprobe_minutes` (default 30),
one short UDP query each, in parallel. Routers are read at most every 10 minutes. The DHCP listener only listens.

## Setup notes

- **DHCP listener (Linux):** run the collector as root, or give the Python binary the capability:
  `sudo setcap cap_net_bind_service=+ep "$(readlink -f .venv/bin/python)"` (repeat after recreating the venv).
  It cannot run on a machine that is itself the DHCP server (port 67 in use); set `dhcp_listen: false` there.
  It sees broadcasts on its own network segment only: a device is caught when it joins or reconnects, not on
  every lease renewal. Some access points with client isolation filter these broadcasts.
- **WSL2:** the default NAT network does not see LAN broadcasts or multicast; enable mirrored networking or run
  the collector on Linux/Windows directly.
- **Docker:** use host networking (`network_mode: host`) so multicast, broadcast and replies to ephemeral ports
  work.
- **Port signatures** only apply when port scanning is enabled (`port_scan.enabled`). The default port list
  includes the identifying ports; if your `config.yaml` sets `port_scan.ports`, add
  `62078, 6466, 7000, 8008, 8009, 5555, 9100, 631, 548, 554, 5000, 1400, 3689`.
- **Firewall:** allow outgoing UDP 53, 5353, 5355 and 3702 and the replies, and incoming UDP 67 for the listener.

## Ping TTL

Replies arrive with the sender's start value (64, 128 or 255) minus one per **router** on the way. Mesh nodes,
access points, repeaters and switches do not count, so on a home network the hop count is normally 0 and a
device behind a mesh node looks the same as one next to the main router; the hop count only shows routing
boundaries (a second router in router mode, a guest network, a VLAN). Where a device sits in the mesh is only
known to the router.

A TTL of **32** is not "64 minus 32 hops": it is the start value of some embedded network stacks and very old
Windows, and it is also seen from devices that are asleep while their Wi-Fi chip answers pings (typically with
slow, irregular replies). It sets no OS, and it does not replace an OS family seen while the device was awake.

## Possibly the same device

A device that switches to a new private MAC address appears as a new device. Its page then lists earlier records
that may be the same device (**Possibly the same device**). Shared traits count more the rarer they are on your
network (open ports, DHCP fingerprint, model, names, ping TTL, IP address, OS, vendor); a switch where one record
stopped being seen shortly before the other appeared adds to the score; records that were online at the same time
are never suggested. These are suggestions only: nothing is merged.

## Limits

- Recent iOS and Android versions often send no hostname with a private MAC address; the DHCP option list still
  reveals the OS family, and the router's client list or a name you set there fills in the rest.
- The OS from the ping TTL is only a family; the Apple DHCP fingerprint cannot tell an iPhone from a Mac. Better
  sources (mDNS model, open port 62078) override these guesses.
- A device using a **rotating** private address (an option on iOS 18 and Android) appears as a new device after
  each change.

## Extending

Rules are plain tables: port and Apple-model rules in `src/device_signatures.py`, DHCP fingerprints in
`src/dhcp_listener.py` (`DHCP_SIGNATURES`), router types in `src/routers/` (see [routers](routers.md)). The trust
order is in `src/identity.py`.

Open plans and findings from the first field test: [next steps](plans/device-identification-next-steps.md).
