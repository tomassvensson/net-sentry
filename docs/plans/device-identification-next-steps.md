# Device identification: next steps

Status: open plans as of 2026-12-14, after the first field test on two separate networks (a FRITZ!Box 7690
network and an ASUS ZenWiFi AX network; they are not connected, except sometimes partly by VPN). Done so far:
see [device identification](../device-identification.md) and [routers](../routers.md).

## 1. Collect raw router answers (blocking the router features below)

Run `python -m src.routers --config config.yaml --dump` on each network (see "Raw dump" in
[routers](../routers.md)), review the masked files and add what they show to this plan. Questions to answer:

- ASUS: does `get_clientlist()` report `rssi`, `curTx`/`curRx` and the AiMesh node per client? Which of
  `get_allclientlist()`, `get_wclientlist()`, `get_cfg_clientlist()` exist on the ZenWiFi firmware, and what do
  `isWL` 3 and 4 mean on the XT8? Field names of the AiMesh node list and its backhaul quality.
- FRITZ!Box: per-device signal strength and speed in the Wi-Fi device lists (`X_AVM-DE_GetWLANDeviceListPath`),
  fields of the mesh topology (`X_AVM-DE_GetMeshListPath`), DSL values and error counters, online monitor.

## 2. Router data per device (after 1)

- Wi-Fi signal strength and link speed measured at the router, band, connected node, connected time; shown on
  the device page ("−71 dBm, 5 GHz, 433 Mbit/s, via node Livingroom") and stored over time.
- The node and band as further traits for the "Possibly the same device" suggestions (`src/device_match.py`).
- Keep one login per poll (ASUS allows one administrator session); consider a configurable poll interval
  instead of the fixed 10 minutes in `src/identification.py`.

## 3. Mesh map (after 1)

A page showing router → nodes/repeaters → devices with band and link quality, from the FRITZ!Box mesh topology
and the ASUS AiMesh data. The ping TTL cannot provide this: mesh nodes bridge and do not lower the TTL.

## 4. Internet line quality (FRITZ!Box; after 1)

DSL sync rates, attainable rates, noise margin, attenuation and CRC/FEC errors, connection uptime and drops as
history, exported as Prometheus metrics for the existing Grafana dashboard; an outage log (when the internet
connection went down and for how long). The ZenWiFi has no modem: WAN status and uptime only.

## 5. Unicast mDNS answers missing on the test system

On the test network no device answered the direct mDNS query (`src/dns_probe.py`, "mDNS (asked directly)"),
not even a Chromecast with Google TV that normally answers mDNS. To check: the test system's OS and firewall
(replies to an ephemeral UDP port), and whether devices only answer queries from source port 5353 (then send
"QU" queries from port 5353, or fall back to the multicast scanner's results for that IP).

## 6. TTL 32 devices

Two devices on the ZenWiFi network answered pings with TTL 32, slowly and irregularly (400–700 ms): one Mac
("Mac", private MAC, all TCP ports closed) and one unnamed device with a private MAC. Hypothesis: the devices
were asleep and their Wi-Fi chip answered the pings. Check: ping the Mac while it is in use (TTL 64 expected
if the hypothesis holds) and `sysctl net.inet.ip.ttl` on it. If confirmed, show "asleep (Wi-Fi chip answers)"
as a device state.

## 7. Smaller items

- ASUS reuses names across devices (`cu2-273W3FBR` shown for a Securitas Direct device, an Apple device and
  devices without a maker). Names shared by devices of different makers are already ignored; watch whether this
  also needs handling for devices without a known maker.
- Port signatures: confirm 9080, 10001 and other ports seen on Google TV devices before adding rules.
- Offer merging from the "Possibly the same device" card once the suggestions have proven reliable (the
  existing `src/mac_merge.py` merges into fixed-MAC devices only).
