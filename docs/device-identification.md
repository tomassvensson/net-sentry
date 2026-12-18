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

## What counts as a sighting

A router can remember a phone's name and addresses long after it leaves. The presence
calendar uses visibility windows. A saved name, an old mesh node or an unanswered ping
does not extend a window.

Linux IPv4 and IPv6 neighbours in the REACHABLE state count as sightings. Other cached
IPv4 entries, including Windows ARP entries without reachability information, remain
candidates for checks. A successful ping, NetBIOS reply or current router association
can confirm them. Live mDNS and SSDP discoveries also count independently.

When station data is polled, an active local FRITZ!Box host or connected Wi-Fi station
can confirm a known device even if it ignores ping. The collector uses only the fresh
poll for this decision and excludes VPN entries from the router host check. Time between
polls, sleeping devices and coverage gaps can affect the recorded times. A sighting
indicates network visibility and cannot establish a person's physical location.

## Reading the evidence panel

The device page shows the most recent positive observation from each source. A
FRITZ!Box mesh node can retain a successful latency reading after the device leaves.
Net Sentry uses the measurement's own timestamp and keeps the original `rt_latency`
value because the mesh response does not specify a unit. The router's poll time
is shown separately. The latest confirmation can come from an active client, a
Wi-Fi association or a successful measurement. A retained measurement never opens
a visibility window or triggers an arrival notification.

Each new measurement is also kept, at the router's own time, and charted on the device page as **Latency measured
by the router**, next to Net Sentry's own ping time. As the unit is not documented, the chart shows the raw value
and how it compares with the ping: the median of router value divided by ping time, over the intervals with both.
About 1 suggests milliseconds, about 1000 microseconds. Kept as long as `router_history.wifi_days`.

A departure estimate spans the last positive observation and the first subsequent
explicit offline poll recorded by this feature. Missing entries, failed polls and
unsuccessful pings cannot establish the upper bound. An interval can span an outage
or more than one visit. New evidence of presence clears the old estimate.

For Bluetooth LE, the collector saves the latest advertised company IDs, service
identifiers, transmit power and address type when available. It discards payload
bytes. A company can supply a protocol or component used in another manufacturer's
product. A random Bluetooth address cannot reliably identify the hardware vendor.
Older records gain these fields only when seen again.

## Bluetooth devices that change their address

Many Bluetooth devices (phones, earbuds, watches, trackers) advertise under a random address that changes every
few minutes, so one device leaves a trail of records. What each address advertised is kept and added up over
scans: company IDs, service UUIDs (e.g. `Google LLC (0xFE2C)`, `Tile, Inc. (0xFEED)`), the transmit power and,
for Apple and Microsoft, the type of each message (e.g. *Apple: Find My (0x12)*, *Apple: AirPods or Beats pairing
(0x07)*, *Microsoft: Swift Pair (0x03)*). Payload bytes beyond a message type are never stored. The device table's
search finds these too, e.g. `tile` or `0xfeed`.

A Bluetooth device's page lists the records with the same name and vendor (both may be empty):

- **Advertisement:** *same as this device*, *matches* (one advertised a part of what the other did: a short-lived
  address has had less time to send every message), or what is in common.
- **Seen at the same time** as this device: certainly a different device; such records cannot be merged.
- **Chains:** records with a matching advertisement whose sightings hand over to each other: one address stops
  being seen and within 10 minutes the next starts, at a signal within 15 dB. A likely trail of one device.
- **Sightings in time order** with length, signal (average, lowest to highest), scans and the gap within a chain.

### Automatic merging

While scanning, a new random address (reported as random, or without a manufacturer prefix) counts as an existing
Bluetooth device when all of these hold:

- the same name and vendor, where no name matches no name and no vendor matches no vendor;
- a matching advertisement: the same, or one a part of the other, or nothing advertised by either;
- the device stopped being seen at most `bluetooth_merge.handover_seconds` (300) before the new address appeared,
  and is not seen in the same scan: a device that is still around is another device;
- its last signal is within `bluetooth_merge.signal_db` (10 dB) of the new one.

Of several candidates, the closest signal and then the shortest gap win. The new address is then stored as an old
address of the device, and its sightings count for the device, so the table keeps one record per device. Once an
hour, the records already stored are chained (as on the device page) and merged into the oldest record of each
chain. For stored records, two neighbours in a chain may also advertise different messages of the same companies:
records from before advertisements added up hold only the last message, and Apple devices, for example, take turns
sending several. Old addresses are deleted `bluetooth_merge.alias_days` (7) days after they were last seen; random addresses
do not come back. Switch it all off with `bluetooth_merge.enabled: false`.

Identical devices, for example four Tile trackers, can only be told apart by when they change address and by
signal. When two change at the same moment, the closest signal decides, which is sometimes the wrong one: their
histories can mix, but there stay about as many records as there are trackers instead of one per address.

### Merging by hand

**Merge this chain into this device**, or select records and **Merge selected into this device**, to keep one
record: the sightings move to this device and the merged records leave the device table (they are kept, marked as
merged). A merge is refused when any two of the records were seen at the same time. Sightings are not split off
again after a merge.

## Inspect a BLE device you own

Choose the most recently seen Bluetooth address on the dashboard. On its detail
page, confirm permission and click **Inspect BLE device**. The confirmation is remembered for
that device: the box is ticked next time, and unticking it brings the question back. In the device
table, select devices and use **Allow inspection** or **Ask before inspecting** to set it for many at
once. If nobody else's devices are in range, `scan.ble_inspection_allowed_by_default: true` in the
config file counts every device without its own decision as allowed. This option requires
a stored BLE advertisement, an enabled BLE scanner and a live, unmerged record.
It is unavailable in the synthetic demo. A rotating address can go out of range
even when the same name is visible under a different address.

The server looks for the selected address for up to eight seconds. It makes
one temporary connection, lists services and characteristics, and requests only
standard device name, appearance, Device Information strings (including serial
number) and battery percentage where readable. It does not write characteristics,
subscribe to notifications or initiate pairing. Cancel any OS pairing prompt.
A phone connection can be interrupted. A device may refuse a connection or
require authentication. The overall timeout is 30 seconds.

Results are returned to the requesting page only. **Clear results** removes them
from the page. Inspection does not refresh presence or follow a device to a new address.
The privacy report distinguishes advertised fields from connected reads. A local
name flag means a name was seen over the air. The displayed name may come from
the operating system.

### Battery history

On a BLE device you own, enable battery tracking and save device settings.
An individual inspection now records the time and valid standard Battery
Service percentage for that address. Other readings, including serial numbers,
are discarded. Bulk inspections never add samples. Reload to see the last 60
readings in order. Disabling tracking deletes this address’s battery history.

A threshold of zero disables low battery alerts. A first low reading or a
crossing from above to at or below the threshold queues an alert on the default
channels while alerts are enabled. Another above-threshold reading rearms it.

### Reading presence

Last seen is a historical window. The status beside it evaluates individual
observations at page load. Open the device to see the score, time, expiry and
reason for accepting or rejecting each one. The highest eligible score wins.
The scores rank sources and do not estimate the probability someone is home.

At standard settings, a router association lasts six minutes, router latency
three minutes from measurement, ping replies two minutes, Bluetooth 90 seconds
and neighbour entries one minute. Profiles multiply these lifetimes, then the
percentage control fine-tunes them. Saving applies the policy to that device’s
presence watch. Existing watches retain window-based timing until configured.
The Internet page lists active VPN peers separately and marks stale polls
unknown after six minutes. No address matching infers a local identity from a VPN peer.
