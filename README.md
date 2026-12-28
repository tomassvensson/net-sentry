# Net Sentry — Rogue device detection and network asset tracking

[![CI](https://github.com/tomassvensson/net-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/tomassvensson/net-sentry/actions/workflows/ci.yml)
[![CodeQL](https://github.com/tomassvensson/net-sentry/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/tomassvensson/net-sentry/security/code-scanning)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=tomassvensson_btwf&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=tomassvensson_btwf)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=tomassvensson_btwf&metric=coverage)](https://sonarcloud.io/summary/new_code?id=tomassvensson_btwf)

> GitHub repo: <https://github.com/tomassvensson/net-sentry>
>
> **⚠️ Legal & Ethics Notice**
> Net Sentry is designed for monitoring **networks and devices that you own or have explicit permission to scan**.
> Scanning networks or devices without authorisation may violate applicable laws (e.g. the Computer Fraud and Abuse Act in the US, the Computer Misuse Act in the UK, or equivalent legislation in your jurisdiction).
> By using Net Sentry you confirm that you have the necessary rights or permissions to scan the target environment.
> The authors accept no liability for any misuse.

---

Net Sentry is a self-hosted **network security and asset tracking** tool. It helps you spot rogue devices, investigate unexpected services and notice changes to router settings or Wi-Fi encryption. It keeps a local history of when each device was visible.

| What happened? | Where to start | What to check |
| --- | --- | --- |
| An unfamiliar device appeared | **Devices → Untagged** | Compare its name, addresses, vendor and first sighting with your router’s clients. A nearby Wi-Fi or Bluetooth signal alone does not establish LAN access. |
| A router blocked repeated connections | **Security → Firewall rankings** | Select the source or destination port to inspect matching events, then check the sender, direction and protocol. A block records an attempted connection. |
| A management page shows a certificate warning | **Network Tools → Router review** | Compare the certificate names, dates and issuer with the address you intended to visit before signing in. |
| A printer or NAS started offering a new service | **Network Tools → Open ports** | Filter by device or TCP port and compare the saved ports with the services you expect. |
| Equipment disappeared | **Devices → device name** | Review visibility windows, check for gaps in collection and enable arrival or departure alerts. |

[Security signals](#which-attacks-can-net-sentry-detect) · [Network Tools](#investigate-with-network-tools) · [Encryption and trust](#encryption-and-trust) · [Firewall investigations](#investigate-a-firewall-notification) · [Try the synthetic demo](examples/synthetic/README.md)

![Searching the device table for one phone and opening its Wi-Fi, latency and traffic history](docs/images/dashboard-tour.gif)

*All screenshots show the built-in [synthetic demo](examples/synthetic/README.md): the devices, names and measurements are made up.*

---

## Screenshots

**Device table**: every device that was seen, with its vendor, signal, ping loss and open ports.

![The device table](docs/images/dashboard.png)

**One device over time**: access point, signal, link rate, ping time and packet loss.

![Wi-Fi, latency and traffic history of one device](docs/images/device-history.png)

**Internet line and router**, for supported routers.

![Line status, sync rate and measured throughput](docs/images/internet.png)

**Wi-Fi statistics**: which access point and band each device used.

![Wi-Fi clients per access point and band](docs/images/statistics.png)

**Notifications**: turned on for nearby devices and tried with a test message.

![Turning on notifications for nearby devices and receiving a test pop-up](docs/images/nearby-notification.gif)

---

## Cybersecurity and asset tracking

### Detect rogue devices and track assets

1. **Build a baseline.** On the Devices page, compare names, vendors, IP and MAC addresses with your asset list and router clients. Tag recognized equipment. Randomized MAC addresses and reused IPs can make one device look like several.
2. **Watch for exceptions.** In Alerts, choose which tags count as unknown, enable LAN join notifications and mark critical assets for offline alerts. Check scanner health before concluding that a missing asset has left.
3. **Track groups.** In Groups, combine devices into a presence rule. For example, notify when every device in a pool of loan laptops is away. Choose an absence threshold that accounts for sleeping devices. Sort candidates by tags, name, vendor or estimated presence changes over 24 hours or seven days.

### Which attacks can Net Sentry detect?

These are indicators to investigate. The available evidence depends on the enabled collectors, router support and where the collector can observe traffic. Configure the relevant rules in **Alerts**.

| Possible threat | What Net Sentry sees | What to check first |
|---|---|---|
| Rogue device or unauthorized network access | An unrecognized device joins the LAN | Compare with guest access, new equipment and private MAC addresses. |
| ARP spoofing or traffic interception | The gateway MAC changes or different MACs claim the same IP | Check for router replacement, failover or an address conflict. |
| Evil twin Wi-Fi access point | A monitored network name appears on an unfamiliar access point or with weaker encryption | Compare the radio address and security mode with your own mesh nodes. |
| DNS hijacking | The collector or a supported router reports changed DNS servers | Check VPN, ISP and administrator changes. |
| Rogue DHCP server | A device accepts an address from an unexpected DHCP server | Compare with authorized DHCP servers and network changes. |
| Unexpected remote access or service exposure | A scan finds a newly open TCP port, or a supported router reports a new forwarding rule or remote administration | Check recent software installs and intended router mappings. A LAN port alone does not prove Internet exposure. |
| Port scanning or repeated connection attempts | The inbound watch sees one source attempt 10 distinct TCP ports or repeat an attempt 20 times within 60 seconds | Compare with monitoring, authorized scans and application retries. TCP attempts alone cannot establish a password attack. |

### Investigate with Network Tools

Open [Network Tools](http://localhost:8000/network-tools) on the collector. The checks run from that computer, so their results describe what it can reach. They do not establish whether the same service is reachable from the public internet.

1. **Check connectivity.** Select a saved device or enter a host. Continuous ping shows latency and lost replies. DNS lookup and traceroute help distinguish a naming problem from a routing problem. A device can ignore ping while still serving requests.
2. **Review the router.** Expand a router to see possible administration links, recorded ports and warnings such as possible Telnet access. Check Wi-Fi encryption and firmware history. Firmware changes require two consecutive matching readings. Missing build details alone do not trigger a change alert.
3. **Review other devices.** Search by name, address or an exact TCP port. Confirm that each device still owns its saved address. Expand one device for individual checks, or use the batch button to run the displayed number of web checks against the filtered list. Clear the filter to include all listed devices. These checks use recorded ports. They do not discover new ports.
4. **Read the response.** Redirect checks inspect the first HTTP response on port 80. Header checks request `/` without credentials and do not follow redirects. They report the status, content type, server metadata disclosure and the presence of CSP, Referrer-Policy, X-Content-Type-Options and, on HTTPS, HSTS. A missing header alone does not establish a vulnerability.

### Encryption and trust

| Evidence | What it tells you | What to do next |
| --- | --- | --- |
| **Review encryption** | The reported Wi-Fi mode mentions open access, WEP, no encryption or TKIP. | Check the corresponding access point and band in the router. An unknown mode means the collector lacks evidence. |
| **Trusted for the IP** | The certificate check negotiated TLS 1.2 or newer and verified the certificate against the collector’s trust store and the saved IP address. | Check the reported expiry. This test covers one connection and does not enumerate every protocol the server accepts. |
| **Issuer not trusted** | The collector could not build a trusted chain. Possible causes include a private CA or a missing intermediate certificate. | Verify the issuer independently and check the server’s chain. Dates and names from the presented certificate are unverified clues. |
| **IP address mismatch** | A DNS name on a certificate does not authenticate a connection by numeric IP. The exact address must appear as an IP subject alternative name under [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.4). | Compare the listed names with a hostname you already trust for that device. Verify the hostname and certificate before entering credentials. |

A failed HTTPS verification stops the web request. Net Sentry may still display details from the unverified certificate. One reported error does not mean all other checks passed.

**Post-quantum readiness.** Choose **Check certificate & PQC** in Network Tools, or run the filtered batch. Read the leaf public key, its issuer’s signature and the TLS key exchange separately. For example, a classical EC certificate can appear alongside a hybrid exchange. Trust and expiry remain separate checks.

| Label | Meaning |
| --- | --- |
| Green · Post-quantum | Recognized [ML-DSA](https://www.rfc-editor.org/rfc/rfc9881.html), [SLH-DSA](https://www.rfc-editor.org/rfc/rfc9909.html) or standalone [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) component |
| Blue · Hybrid | A recognized [TLS group](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) that combines classical key exchange with ML-KEM |
| Amber · Classical | A component such as RSA, ECDSA or X25519 to include in a migration inventory |
| Gray · Unknown | Missing evidence, an unsupported runtime or an identifier outside the recognized set |

This is one connection from the collector. The client’s TLS library affects the result. A classical exchange does not rule out hybrid support for other clients. The cipher suite alone cannot identify the TLS 1.3 exchange. The check does not grade the full certificate chain or guarantee future security. If trust fails, the certificate details come from a separate unverified read and may differ from the original connection.

**Protect Net Sentry itself.** Keep the dashboard on loopback for local use. For remote administration, follow the [authenticated Caddy HTTPS setup](docs/production-readiness.md). Restrict access to the database and backups, which can contain device names, network addresses and presence history. The optional [Android update feed](android/README.md) serves the APK and checksum over plain HTTP on the LAN. Use it only on a trusted network and keep the original signing key private.

### What the collector can see

- **Inbound activity** offers a ten-minute manual watch. For continuous monitoring, enable **Alerts → Network and security → Suspicious inbound activity**. The dashboard service watches its default IPv4 interface even with the browser closed and resumes after restart. By default, one source reaching 10 distinct TCP ports, 20 attempts to one port or 20 ICMP echo requests within 60 seconds triggers a notification. Adjust thresholds, channels and the 30-minute repeat cooldown in Alerts. The notification task checks for incidents about every 30 seconds. The live view keeps the latest 100 events in memory. Filter by device, IP, port or service. **Pause display** freezes the rows while monitoring continues. Read each row from the source device and IP to the collector’s destination IP and port. Names come from the current inventory and service labels are inferred from port numbers. A TCP opening packet does not tell you whether the connection or a login succeeded. Alert history includes source IPs, which also go to your selected channels. Capture requires Scapy and packet capture permissions (Npcap on Windows). Traffic solely between other hosts is outside this watch.
- **Possible cameras** uses inventory clues and recorded RTSP ports. It does not open video streams.

Net Sentry does not block attacks, inspect login credentials or establish whether a machine is compromised. Correlate findings with firewall, authentication and endpoint logs. Keep the dashboard and its inventory private. See [Security](#security) for deployment guidance.

## Features

| Feature | Details |
| --- | --- |
| **WiFi scanning** | Discovers nearby access points (SSID, BSSID, signal, channel, encryption). Uses `netsh` on Windows, `nmcli`/`iw` on Linux. Lists access points, not the devices connected to them |
| **Bluetooth / BLE** | BLE discovery of nearby devices via `bleak` on Windows and Linux. On Windows, also lists Bluetooth devices the PC already knows, such as paired ones |
| **ARP table** | Reads the kernel ARP cache for currently-reachable LAN devices |
| **Ping sweep** | ICMP sweep of configured subnets (useful in NAT/WSL2 setups) |
| **Network segments** | Label subnets (`192.168.1.0/24` → `"office"`) for display grouping |
| **Port scanning** | Optional TCP connect-scan of each network device; results cached per device |
| **mDNS / Bonjour** | Discovers `.local` services on the LAN |
| **SSDP / UPnP** | Discovers UPnP-advertising devices |
| **NetBIOS** | Reverse-resolves Windows hostnames from IP |
| **IPv6 NDP** | Reads IPv6 neighbour discovery table |
| **Monitor mode** | Passive 802.11 capture via Scapy, including devices outside the local network (Linux, or Windows with Npcap and a suitable adapter) |
| **SNMP** | Polls SNMP-capable devices for system description (set `snmp.enabled` and `snmp.subnet` or `snmp.target_hosts`) |
| **Home Assistant** | Enriches device names and areas from HA `device_tracker.*` entities |
| **OUI vendor lookup** | Maps MAC OUI prefix to manufacturer name |
| **Device identification** | Names, OS and model for devices with private (randomized) MACs: router client lists (FRITZ!Box, ASUS/ZenWiFi), DHCP requests, router DNS, mDNS, LLMNR, NetBIOS, WS-Discovery, open ports and ping TTL; see [device identification](docs/device-identification.md) |
| **Synthetic development data** | Hardware-free UI demo and collector replay; see [synthetic examples](examples/synthetic/README.md) |
| **Device table filters** | Search and filter the table (tags, type, category, last seen, ports, address, notifications); save filters by name and pick one to open the table with |
| **Bluetooth look-alikes** | Records with the same name and vendor, chains of rotating addresses with their signal, and merging them into one device; advertised services and message types kept |
| **Device groups** | Rules such as "none of our phones is here" over several devices, with notifications and Home Assistant sensors ([setup](docs/home-assistant.md)) |
| **Operations** | Collector freshness, pending writes, retries, alert delivery, slow scan phases and a rolling two-day comparison |
| **Statistics** | Devices around over time, weekly heatmaps, signal vs ping, loss and connection speed, devices per signal strength, worst connections, Wi-Fi roaming, busiest devices and scanner health |
| **Bulk actions** | Select devices in the table to hide them until they appear again, delete them with their history, or scan ports or Bluetooth info together |
| **Ping history** | Ping time and packet loss over time on each device's page |
| **Visibility windows** | Only start/end of each presence window is stored (efficient, not every ping) |
| **REST API** | Versioned FastAPI at `/api/v1/` with JSON endpoints |
| **Web dashboard** | HTMX-powered live table at `http://localhost:8000/` |
| **Prometheus metrics** | Scraped at `http://localhost:8000/metrics` |
| **Grafana dashboard** | Pre-provisioned dashboard (included in repo) |
| **MQTT** | Publishes device events to an MQTT broker |
| **Alerts** | Log or webhook (Slack / PagerDuty format) on new device discovery |
| **Presence monitoring** | Notifies when a watched device appears or disappears after a stable period |
| **DHCP leases** | Imports device and hostname info from ISC DHCP lease files |
| **Whitelist** | Mark trusted devices; unknown devices are flagged |
| **Export** | CSV and JSON export via CLI flag or API endpoint |
| **Alembic migrations** | Schema is versioned with Alembic; missing tables and columns are also added at startup |
| **Observability** | Optional JSON logging and OpenTelemetry tracing |
| **Scanner plugins** | Third-party scanners register through Python entry points |
| **Docker** | Single-container scanner + optional Prometheus/Grafana stack |

---

## Reporting problems

Every dashboard page has **Report a problem**, and empty results ask **Didn’t find what you were looking for?**. Both show the whole report first: version, page, browser, your description and the errors this browser tab ran into, without IP or MAC addresses, device page names or search terms. The errors stay in the tab. Nothing is sent automatically, to your server or to the project. Copy the report, or tick the box and open a prefilled public GitHub issue.

## Quick Start

### Prerequisites

- Python 3.13+
- Windows or Linux. Under WSL or in a container on Windows, Net Sentry cannot see your LAN, WiFi or Bluetooth, so run it directly on Windows
- For BLE scanning: Bluetooth turned on, and BlueZ on Linux
- For monitor mode: a compatible wireless adapter + Scapy (`pip install -e ".[monitor]"`); Windows also needs Npcap with raw 802.11 support. See [Monitor mode](#monitor-mode)

### Install

```bash
git clone https://github.com/tomassvensson/net-sentry.git
cd net-sentry
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows:
.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
cp config.yaml.example config.yaml
# edit config.yaml as needed
```

Or install the exact versions CI uses with [uv](https://docs.astral.sh/uv/): `uv sync --extra dev`.

### Optional extras

The base install runs the scanner and the web UI with SQLite. Extras add what only some setups need:

| Extra | Adds | Needed for |
|---|---|---|
| `dev` | pytest and plugins, ruff, mypy, bandit, pip-audit, pre-commit, Playwright, testcontainers, Scapy | Tests, linters and pre-commit hooks. Browser tests also need `playwright install chromium`; PostgreSQL tests need Docker |
| `monitor` | Scapy | [Monitor mode](#monitor-mode) |
| `postgres` | pg8000 driver | A PostgreSQL database (`DATABASE_URL=postgresql+pg8000://…`); see [With PostgreSQL](#with-postgresql) |
| `observability` | OTLP gRPC exporter | `tracing.exporter: otlp`. Without it, spans go to the console instead, with a warning |
| `tracing` | Nothing any more | Kept so existing installs keep working: the OpenTelemetry SDK and FastAPI instrumentation are base dependencies now |

Install one or more with `pip install -e ".[dev,postgres]"`, or with uv: `uv sync --extra dev --extra postgres`.
Plain `uv sync` removes extras that are not named, so name every extra you use, or use `uv sync --all-extras`.

### Run a single scan

```bash
net-sentry --once
```

### Run continuously

```bash
net-sentry --continuous
# or set continuous: true in config.yaml and run:
net-sentry
```

### Force a fresh TCP port scan

```bash
net-sentry --once --rescan-ports
```

By default this scans the configured shortlist of common TCP ports for speed.
Use a full TCP range scan when you need parity with deeper port scanners:

```bash
net-sentry --once --full-port-scan
```

### Export all known devices

```bash
net-sentry --export csv
net-sentry --export json --output devices.json
```

---

## CLI Reference

```text
net-sentry [OPTIONS]

Options:
  --once            Run a single scan cycle and exit (overrides config.scan.continuous)
  --continuous      Run in continuous loop (overrides config.scan.continuous)
  --rescan-ports    Force fresh TCP port scan for all discovered network devices
  --full-port-scan  Scan TCP ports 1-65535; implies --rescan-ports
  --export csv|json Dump all known devices and exit (no scan)
  --output PATH     Write --export output to file instead of stdout
```

---

## Configuration

Copy `config.yaml.example` to `config.yaml` and edit.  Key sections:

```yaml
scan:
  continuous: false          # override with --continuous / --once
  interval_seconds: 60
  wifi_enabled: true
  bluetooth_enabled: false
  ble_enabled: true
  ble_inspection_allowed_by_default: false  # true: no confirmation before reading a device over Bluetooth
  arp_enabled: true
  snmp_enabled: false
  monitor_mode_enabled: false

ping_sweep:
  enabled: true
  subnets:
    - "192.168.1.0/24"
    - "192.168.2.0/24"
  subnet_labels:
    "192.168.1.0/24": "office"
    "192.168.2.0/24": "IoT"

port_scan:
  enabled: true
  ports: [22, 80, 443, 445, 3389, 8080]
  timeout_seconds: 0.5

home_assistant:
  enabled: true
  url: "http://homeassistant.local:8123"
  token: "eyJ..."         # long-lived access token from HA Profile -> Security

api:
  enabled: true
  host: "127.0.0.1"
  port: 8000
  auth_enabled: false     # localhost-only example

mqtt:
  enabled: false
  broker_host: "localhost"
  broker_port: 1883
  topic_prefix: "net-sentry"
```

### Monitor mode

Monitor mode observes nearby Wi-Fi transmitters regardless of which network they join. It can also
find devices probing for networks. It works on Linux and Windows with Npcap; most built-in adapters
do not support it. Use a dedicated adapter, since monitor mode disconnects it from its access point.

On Linux, put the adapter in monitor mode first:

```bash
pip install -e ".[monitor]"
sudo ip link set wlan1 down
sudo iw dev wlan1 set type monitor
sudo ip link set wlan1 up
```

On Windows, install [Npcap](https://npcap.com/#download) with **Support raw 802.11 traffic (and monitor
mode) for wireless adapters** enabled. Install Scapy with `pip install -e ".[monitor]"`, then run this
in an Administrator PowerShell, replacing `Wi-Fi 2` with the dedicated USB adapter's name:

```powershell
& "$env:SystemRoot\System32\Npcap\WlanHelper.exe" "Wi-Fi 2" mode monitor
```

Set `monitor_mode.interface` below to that adapter name on Windows, or to the monitor interface name
on Linux. Windows channel hopping uses Npcap's WlanHelper and requires Administrator permissions.
Net Sentry checks the adapter's mode and does not switch an ordinary Wi-Fi connection automatically.
To return the Windows adapter to normal Wi-Fi use, run the same command with `mode managed`.

```yaml
scan:
  monitor_mode_enabled: true
monitor_mode:
  interface: "wlan1"
  channel_hop: true             # Needs iw and CAP_NET_ADMIN
  hop_interval_seconds: 0.5
  capture_duration_seconds: 30
```

Linux capture needs root or `CAP_NET_RAW`; Windows capture needs the installed Npcap driver's permissions.
It also picks up devices that are not yours, so check that this
is allowed where you are. Phones randomize their MAC addresses while probing, so one phone can appear
as several devices.

---

## REST API

The API is versioned under `/api/v1/`.  OpenAPI docs are at `http://localhost:8000/docs`.

### Interactive docs & schema

```bash
# Swagger UI
open http://localhost:8000/docs
# ReDoc
open http://localhost:8000/redoc
# Raw OpenAPI JSON schema
curl http://localhost:8000/openapi.json
```

### Example requests

```bash
# Health check
curl http://localhost:8000/api/v1/health

# List all devices (paginated)
curl "http://localhost:8000/api/v1/devices?limit=20&offset=0"

# Get a specific device
curl http://localhost:8000/api/v1/devices/aa:bb:cc:dd:ee:ff

# List visibility windows for a device
curl http://localhost:8000/api/v1/devices/aa:bb:cc:dd:ee:ff/windows

# Summary stats
curl http://localhost:8000/api/v1/summary

# Export all devices as JSON
curl http://localhost:8000/api/v1/export/devices.json

# Obtain a JWT (when auth is enabled)
curl -X POST http://localhost:8000/api/v1/auth/token \
     -d 'username=admin&password=changeme'

# Authenticated request
curl -H 'Authorization: Bearer <token>' \
     http://localhost:8000/api/v1/devices
```

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/health` | Health check -> `{"status":"healthy", ...}`, including database connectivity |
| `GET` | `/api/v1/devices` | List all known devices (supports `limit`/`offset`) |
| `GET` | `/api/v1/devices/{mac}` | Single device |
| `GET` | `/api/v1/devices/{mac}/windows` | Visibility windows for a device |
| `GET` | `/api/v1/devices/{mac}/timeline` | Timeline data for a device |
| `GET` | `/api/v1/devices/{mac}/merge-candidates` | Possible duplicates of a randomized-MAC device |
| `PATCH` | `/api/v1/devices/{mac}/notes` | Update a device's notes |
| `POST` | `/api/v1/devices/{mac}/photo` | Upload a device photo |
| `GET` | `/api/v1/summary` | Summary statistics |
| `GET` | `/api/v1/export/devices.csv` | Export all devices as CSV |
| `GET` | `/api/v1/export/devices.json` | Export all devices as JSON |
| `GET` | `/api/v1/export/windows.csv` | Export visibility windows as CSV |
| `POST` | `/api/v1/auth/token` | Obtain JWT (when auth enabled) |
| `GET` | `/metrics` | Prometheus metrics (no auth) |
| `GET` | `/` | HTMX web dashboard |
| `GET` | `/devices/{mac}` | Device detail page |
| `GET` | `/devices/{mac}/timeline` | Device timeline page |

---

## Metrics & Observability

Net Sentry exposes Prometheus metrics at `/metrics`, including:

- `net_sentry_devices_total` — gauge of known devices by type
- `net_sentry_new_devices_total` — counter of newly discovered devices
- `net_sentry_scans_total` — scan cycle counter
- `net_sentry_scan_errors_total` — scan errors by scanner
- `net_sentry_scan_duration_seconds` — scan latency histogram

See `src/metrics.py` for the full list.

### Monitoring the collector

Open **Operations** (`/operations`) to check whether the collector and background tasks are keeping up.
The page refreshes every 15 seconds while visible. `/api/v1/operations` returns the same report as JSON
under the dashboard's access controls. The health endpoint alone cannot confirm that writes are progressing.

- The live view covers this process since startup. It shows the last successful operation, failure count,
  queued items and oldest waiting item where applicable. When the API and collector run separately, use
  recorded cycles for collector history. External delivery counts individual channel outcomes. A quiet
  receiver or a channel with nothing to send can stay idle.
- The collector records timings and cumulative counters with each completed scan. They follow the existing
  90-day scan history retention. The report compares the last 24 hours with the preceding 24 hours.
  It includes the number of successful background operations during the longest measured scan. A measured
  span of 24 hours can include downtime. Check the cycle count and gaps too.
- Counter changes are attributed to the next recorded cycle. A restart can lose increments after the final
  recorded sample. Lock errors count SQLite busy/locked exceptions. A gap means **more than 25 seconds**
  between consecutive recorded connectivity checks. A failed reachability check still counts as a sample.
  Old scans contribute durations but have no phase timings or counters.

Before upgrading, stop the collector and back up the database, including any SQLite WAL data, and the
current release. Migration 045 corrects reversed visibility window endpoints. Migration 046 adds nullable
measurements to scan history. Keep database and service log backups private.

### Collector logs and recovery

A one-off scan prints the device table. Continuous scans show it in an interactive terminal and omit it when
output goes to a service log. JSON logging uses UTC and omits the table in both modes. Keep old logs private
because earlier versions printed device names and addresses on every scan.

The [Windows service](deploy/service/README.md) rotates `service.log` at 10 MiB and retains five archives
by default. Older launchers that redirect directly to that file need updating to use `python -m src.service_log`.

The collector commits sightings before waiting for device identification, port results or discovery webhooks.
If the database temporarily refuses a write, the connectivity monitor keeps up to 60 samples in memory and
retries them in timestamp order. Restarting the process discards any samples still waiting to be saved.

The automatic two-week absence warning fires once per absence per collector run. Set `alert.repeat_unseen: true`
in the alert section to repeat it after each cooldown. Individual disappearance rules and dashboard alerts
have their own settings.

The inventory gauges exclude merged aliases. Visible devices have a sighting within `scan.gap_seconds`.
New-device counters count inserted records, including new randomized addresses, so they cannot count distinct
physical devices. Scanner errors count each failed scanner once per completed cycle, including failures reported
without throwing an exception. Router failures share the label `Router` to keep configured names out of metrics.

### Grafana

A pre-built dashboard JSON is included at `grafana/provisioning/dashboards/net-sentry.json`.
It is auto-provisioned when you start the dashboards stack (see Docker section below).

---

## Docker

### Minimal stack (scanner only)

**Linux:**
```bash
docker compose up net-sentry
```

**Windows (Docker Desktop):**
```bash
docker compose -f docker-compose.yml -f docker-compose.windows.yml up net-sentry
```
> The Windows override removes `network_mode: host` and the `/dev/bluetooth` device mount, which are Linux-only.
> Port 8000 is mapped to localhost. Bluetooth and raw-socket scanning is limited on Windows.

### Full stack (scanner + Prometheus + Grafana)

```yaml
# docker-compose.yml is already in the repo
# Prometheus: http://localhost:9090
# Grafana:    http://localhost:3000  (admin / GF_SECURITY_ADMIN_PASSWORD from .env;
#             if unset, admin / admin and Grafana asks for a new password on first login)
```

```bash
docker compose --profile dashboards up
```

### With PostgreSQL

```bash
# First set POSTGRES_PASSWORD and PGADMIN_DEFAULT_PASSWORD in .env (see .env.example);
# Postgres and pgAdmin need them to start.
docker compose --profile postgres up
# Then set DATABASE_URL=postgresql+pg8000://net-sentry:<POSTGRES_PASSWORD>@localhost:5432/net-sentry
```

Running Net Sentry outside Docker against PostgreSQL needs the `postgres` extra for the pg8000 driver:
`pip install -e ".[postgres]"` or `uv sync --extra postgres`. The Docker image already includes it.

---

## Database Migrations

Schema changes are managed with Alembic.

```bash
# Apply all pending migrations
alembic upgrade head

# Create a new migration
alembic revision --autogenerate -m "my change"
```

At startup, `init_database()` creates missing tables and adds missing columns, but does not run
Alembic migrations. Run `alembic upgrade head` yourself after upgrading. See
[docs/database-migrations.md](docs/database-migrations.md).

---

## Development

### Pre-commit hooks

Pre-commit hooks run ruff (lint and format), mypy, bandit, actionlint (workflows), shellcheck (shell scripts), hadolint (Dockerfile), yamllint, codespell and djlint (templates, lint only) before each commit. CI runs the same checks, plus `npm run check` for the browser JavaScript.

```bash
# Install hooks (once per clone)
pre-commit install

# Run all hooks manually against all files
pre-commit run --all-files

# Update hook versions
pre-commit autoupdate

# Optional pre-push hook: JavaScript type-check and lint, then the quick tests
cp scripts/pre-push.sh .git/hooks/pre-push && chmod +x .git/hooks/pre-push
```

### Dependencies

`uv.lock` pins every dependency for CI and the Docker image. After changing dependencies in
`pyproject.toml`, run `uv lock` and commit the result; CI fails if the two disagree.

### Pushing changes

GitHub only receives commits that already passed CI on GitLab. Instead of `git push`, run:

```bash
scripts/push-via-gitlab.sh               # GitLab pipeline -> green -> push to GitHub -> watch Actions
scripts/push-via-gitlab.sh --windows     # also run the slow Windows tests on GitLab first
scripts/push-via-gitlab.sh --gitlab-only
```

The default run takes about 4 minutes. GitLab skips Windows unless you pass `--windows`, so a
Windows-only failure first shows up on GitHub, after the commit has reached `main`.

On failure the script prints the failing jobs' logs and does not touch GitHub.
`.gitlab-ci.yml` mirrors `.github/workflows/ci.yml` (SonarCloud, CodeQL, ZAP, Lighthouse and the
Docker-based jobs stay GitHub-only); keep the two in sync when changing CI.

### SonarCloud authentication

GitHub Actions uses secretless analysis: GitHub OIDC is exchanged for a short-lived,
project-scoped SonarCloud token on each run. No `SONAR_TOKEN` secret or manual renewal is needed.
Enable **Secretless analysis for GitHub Actions** in the SonarCloud organization's
**Administration > Organization settings > Analysis**, and bind the project to its GitHub repository.

`sonar-project.properties` points at the main project. To scan a fork with its own bound SonarCloud
project, enable secretless analysis in that organization and set the `SONAR_PROJECT_KEY` repository
variable. The authentication action supplies the organization key automatically. Unconfigured forks,
pull requests from forks, and Dependabot runs skip the scan.

### Running checks locally

```bash
# Run all tests
pytest --timeout=60

# Run only fast unit tests (skip integration / E2E)
pytest -m "not integration and not e2e" --timeout=60

# Lint + type-check
ruff check .
mypy src/

# JavaScript in src/static/js: type-check and lint (needs Node.js; run `npm ci` once first)
npm run check

# Coverage report
pytest --cov=src --cov-report=term-missing
```

The browser scripts stay plain JavaScript with no build step. Types are written as JSDoc comments and checked by `tsc --checkJs` (`tsconfig.json`). The types of the objects the scripts share through `window` are in `src/static/js/globals.d.ts`.

---

## Security monitoring across devices

Use the navigation buttons on any dashboard page to switch sections. On narrow screens, open **☰ Menu**. The current section is highlighted.

Open **Security** for sensor status, findings before cooldown, recent alerts and links to the existing rules. Review unknown joins, gateway and DNS changes, additional DHCP servers, suspicious Wi-Fi networks, newly open ports and scanner failures. Check each rule and the general alert switch. For a known SSID, pin trusted BSSIDs before enabling strict checking. Include every legitimate mesh radio.

**Alerts → Network security signals** uses your default channels unless overridden. IP and hardware addresses can be sent to those channels. Checks run about every 30 seconds with the dashboard closed. A 60-second window groups failed logins, firewall blocks, distinct blocked destinations and Wi-Fi authentication, deauthentication and disassociation bursts. Recognized IPS events and security warnings can alert immediately on the next check. Up to five notifications are generated per check, with a default 30-minute cooldown per source, finding and address.

1. Reserve private IPv4 addresses for the collector, ASUS and Synology. Enter the collector address and one address per sender in Alerts. Empty fields for all three disable syslog. Allow inbound UDP 5514 only on the private interface from those same senders. Update the firewall too if addresses change. UDP lacks sender authentication and encryption. Keep it on a trusted LAN and never forward this port from the internet.
2. On ASUS, check **System Log → General Log → Remote log server**. In Synology **Log Center → Log Sending**, include system and connection logs. Send both to the collector on UDP 5514. Check the last receipt times under Security. Firmware and log language affect recognition. A receipt proves delivery only.
3. Check AiProtection switches on Security when ASUS polling is available. Unknown means the firmware did not provide a recognized value. If IPS events are absent from syslog, export the AiProtection CSV and import it under Security. Historical imports retain up to 500 normalized records locally without replaying alerts. Raw messages and packet contents are discarded by this feed.

### Investigate a firewall notification

Open **Security → Live syslog** and select the sender. The preview refreshes every five seconds. In **Firewall rankings**, select a source IP or port and protocol to pause the display and see the matching blocks, including possible retries. **Back to rankings** restores the previous page and pause state. Pause it to inspect a burst or select **Recognized only** to hide messages that did not match a rule. The preview holds 200 accepted messages by default. Change **Retained syslog rows** under **Alerts → Network security signals** (1–100,000). The database stores only parsed fields and message IDs. The receiver writes changes about once a second and flushes on graceful shutdown. A crash can lose the latest unsaved messages. Shrinking drops the oldest messages. Restarting restores the retained history without replaying alerts. Rankings use the full filtered buffer and the table shows 100 rows per page. Select **Estimate attempts** to group TCP blocks from the same sender with matching source and destination IPs and ports within 60 seconds of the first block. Reused ports can produce false matches. UDP, missing ports and explicit ACK, FIN, RST or PSH flags remain separate. This estimate does not change alert thresholds. It shows receipt time in UTC, sender, classification and any parsed endpoints, ports and protocol. A blank field means the parser could not determine it.

Routine firewall threshold crossings are grouped into one summary per 24 hours, starting with the first crossing. Change **Routine firewall summary interval** in Network security signals or set it to zero for immediate alerts. Each matching observation remains visible in Security. Failed logins, unusual blocked destinations and correlated warnings retain their own delivery rules.

Filter the syslog by event, port, IP, interface or MAC. ASUS station events can include the radio interface, station MAC, signal strength, status and reason codes. Wi-Fi action-frame delivery failures and DHCP events are informational. A failed management transmission alone does not establish a router crash or an attack. These details are available only for new messages. Protect the database and its backups as they contain device identifiers.

A firewall alert counts matching messages within a minute. Retries can generate several messages for one connection. Compare the source and destination columns to see whether one host contacted several ports. A block alone does not establish a successful intrusion. For older events, consult the original sender’s logs.

### Monitor router configuration changes

With **Network security signals** enabled, the collector checks configured routers about every five minutes. Open **Security → Router security settings** to see the last reading. The first valid value for each setting becomes its baseline. Unavailable readings preserve that baseline. Later changes use the rule’s notification channels and cooldown. Wi-Fi mode alerts trigger only on a downgrade.

| Router | Readings when exposed by firmware and permissions |
| --- | --- |
| ASUSWRT | WAN administration, UPnP, WPS, firewall, DMZ host, port forwarding and rules, Wi-Fi modes, AiProtection master and individual switches, WireGuard peer slots 1–10 |
| FRITZ!Box via TR-064 | Remote administration, UPnP, WPS, Wi-Fi modes, enabled mappings including wildcard forwarding, IPv6 firewall status and router account changes |

The rule count and fingerprint reveal edits even when the number of rules stays the same. A wildcard mapping alone cannot confirm a DMZ. Check the AiProtection master switch alongside its individual switches. FRITZ!Box user changes and WireGuard slot enablement do not establish that someone created a VPN account. Explicit VPN account or peer creation messages can also trigger a syslog alert. No router settings are changed.

### Traffic and correlation

When available, per-client router byte counters are compared across full hours (at least six prior samples and a 100 MiB minimum). The monitor adapter separately compares sampled Wi-Fi bytes for known clients (six prior active intervals and 1 MiB minimum). Both default to four times the recent mean. Channel hopping, roaming and downloads can cause spikes. Blocked destination counts cover logged blocks only. Related observations over ten minutes use IP or inventory MAC matches. DHCP reuse and spoofing can lead to mistaken associations. These signals warrant review and cannot prove an attack or cover every connection between peers.

On **Nearby devices**, **Include only** and **Exclude only** match a single distinct named capability. Data rates do not count as additional capabilities.

## Security

- `config.yaml.example` binds to `127.0.0.1` with API authentication disabled. Omitting
  `api.auth_enabled` also leaves authentication disabled. Before exposing the dashboard beyond
  localhost, set `api.auth_enabled: true`, configure at least one bcrypt-hashed `api_users` entry,
  and serve it over HTTPS with secure cookies. Set `NET_SENTRY_JWT_SECRET`
  through your deployment's secret management to keep tokens valid across restarts. An unset or placeholder
  key falls back to one random key held only in process memory; Net Sentry never writes generated keys to
  configuration files. Tokens signed with the fallback key expire when the application restarts.
- Alert logs omit device addresses, names, vendors, and private rule labels. Rule messages use their
  one-based position in `alert.rules`; device observations remain available in the dashboard and database.
- Docker Compose has no default PostgreSQL or pgAdmin password: set them in `.env`.
- The scanner requires `NET_ADMIN` / `NET_RAW` capabilities (or root) for raw-socket operations.
  The Docker container is **not** run in `privileged` mode by default.
- See [SECURITY.md](SECURITY.md) for the vulnerability disclosure policy.

---

## Architecture

```text
net-sentry/
├── src/
│   ├── main.py            # Entry point: CLI, scan orchestration, display
│   ├── config.py          # Dataclass-based config loader (config.yaml)
│   ├── models.py          # SQLAlchemy ORM models (Device, VisibilityWindow)
│   ├── database.py        # DB init, session factory, retention
│   ├── device_tracker.py  # Visibility window logic
│   ├── mac_merge.py       # Randomized-MAC merge candidates
│   ├── presence_monitor.py  # Watched-device appear/disappear notifications
│   ├── api.py             # FastAPI application (REST + HTMX dashboard)
│   ├── auth.py            # JWT auth helpers
│   ├── templates/, static/  # Dashboard HTML and assets
│   ├── metrics.py         # Prometheus metrics
│   ├── tracing.py         # OpenTelemetry tracing
│   ├── logging_setup.py   # Plain and JSON logging
│   ├── wifi_scanner.py    # WiFi scanning
│   ├── bluetooth_scanner.py  # Classic BT + BLE
│   ├── network_discovery.py  # ARP table + ping sweep (network_segment support)
│   ├── port_scanner.py    # TCP connect-scan with port name resolution
│   ├── home_assistant.py  # HA REST API client for device enrichment
│   ├── mdns_scanner.py    # mDNS/Bonjour
│   ├── ssdp_scanner.py    # SSDP/UPnP
│   ├── netbios_scanner.py # NetBIOS name resolution
│   ├── ipv6_scanner.py    # IPv6 NDP table
│   ├── dhcp_scanner.py    # ISC DHCP lease files
│   ├── scanner_plugin.py  # Third-party scanner plugin interface
│   ├── monitor_scanner.py # 802.11 monitor mode (Scapy)
│   ├── snmp_scanner.py    # SNMP polling
│   ├── mqtt_publisher.py  # MQTT event publishing
│   ├── alert.py           # New-device alerting
│   ├── whitelist.py       # Known-device management
│   ├── categorizer.py     # Device type categorization
│   ├── fingerprint.py     # OS / device fingerprinting
│   └── oui_lookup.py      # MAC vendor resolution
├── alembic/               # Database migrations
├── tests/                 # pytest unit + integration + E2E tests
├── grafana/               # Grafana provisioning
├── prometheus/            # Prometheus config
├── ansible/               # Deployment role
├── scripts/               # Push, pre-push and OUI update scripts
├── docs/                  # Architecture, migrations, decision records
└── docker-compose.yml
```

---

## Demo

Try the dashboard with made-up data, without scanning anything:

```bash
python -m src.demo --output .cache/demo --serve
```

Then open `http://localhost:8001/`. The output directory must not exist yet.

---

## ADRs

Architecture decision records live in [docs/adr/](docs/adr/).

For a full architecture description see [docs/architecture.md](docs/architecture.md).

---

## License

[MIT](LICENSE)

### Manual port scans in the web UI

The dashboard shows cached open TCP ports and offers **Scan ports** for each device with a usable IPv4 address, plus **Scan ports on all devices**. Device detail pages show the same results and scan control. Manual scans run in the background using `port_scan.ports`, `timeout_seconds`, and worker settings, even when automatic scanning is disabled. One manual job runs at a time; the UI reports progress and refreshes results when finished. Bluetooth-only devices and other devices without a usable IP address cannot be port scanned. “None found” means no configured TCP ports accepted a connection; service labels are inferred from port numbers.

Before a scan replaces ports that are already on record, the dialog asks whether to **merge** (keep the known ports and add the new ones) or **replace** them (`mode=merge|replace` in the API); a full scan carries its warning in the same dialog. **Scan UDP ports** probes the `port_scan.udp_ports` shortlist with a request each, **Full UDP scan** all 65,535 UDP ports; results are kept apart from the TCP ports. A UDP port that answers is open, one that stays silent is shown as open or filtered. **Identify services** connects to each open TCP port (and asks the UDP ports that answered), reads the banner or sends the smallest request that suits it (`GET /`, a TLS handshake, an SMB2 negotiate) and shows service, product, version, page title and TLS certificate; it never logs in. Keyboard: Up/Down highlight a device, Space or x tick it, Enter opens it, s edits its tags, Esc clears, / searches, r refreshes, g then n, i, s, a, r or d opens a page, and u goes up a level.

BLE sightings retain received signal strength (RSSI in dBm) from advertisements. The dashboard Signal column shows the latest available reading, and visibility windows retain minimum and maximum readings. The Windows classic Bluetooth device-list scan does not supply RSSI; those devices show no signal unless also observed through BLE. RSSI varies with obstacles, orientation, and transmit power and is not a calibrated distance measurement.

Network devices show their latest ICMP ping round-trip time in the dashboard Signal column, with the measurement time in a tooltip and on device details. Each scan cycle sends one echo request per distinct discovered IPv4 address, with up to eight hosts measured concurrently and a one-second reply timeout. Set `scan.network_ping_enabled: false` to disable these probes. Only the latest result is retained; ping values are separate from radio RSSI and visibility history. “No ping reply” can mean a sleeping device, an unreachable address, or ICMP filtering, and does not establish that the device is offline. Ping measures network responsiveness, not physical distance or connection bandwidth.

Manual port scans of devices without a sighting inside `scan.gap_seconds` first send a ping. If the device does not reply, the request remains pending instead of replacing cached ports with an empty result. Pending requests survive restarts and are retried after each discovery cycle, even with automatic port scanning disabled. A successful ping or a recent scanner sighting allows the scan; devices that block ICMP can therefore still be scanned after rediscovery. Retries use the latest known IP address, and the dashboard marks pending requests as “Waiting for device”.

For network devices, **Scans / replies** shows cumulative ICMP replies / attempts and the percentage without an echo reply (for example `18/20 pings · 10.0% loss`). The counters include discovery ping checks and stale-device port-scan reachability checks. They start with new measurements, survive restarts and IP changes, and use atomic updates when scanner and UI checks overlap. Local failures such as a missing ping executable do not count as lost replies. Ping loss can reflect ICMP filtering, sleeping devices, or unreachable addresses, not just network packet loss. Wi-Fi and BLE entries retain their sighting counts because passive discovery has no equivalent request/reply denominator.

Device visibility histories also show per-window ping replies / attempts and ping loss for network devices (and other devices with recorded ping checks). These counters aggregate within each visibility window rather than storing individual ping rows. Measurements made outside a recent visibility window remain in lifetime totals only. Historical windows without recorded outcomes show “Not recorded”; a window already in progress when tracking starts covers only measurements since its tooltip timestamp. The window API and CSV export include these statistics.

### Radio diagnostics

Open **Radio diagnostics** from the dashboard to see aggregate monitor-capture summaries: observed frame/retry counts, reported bad-FCS flags, signal level, and noise/SNR when the adapter actually supplies them. A missing noise or frequency field stays unavailable. Capture samples are incomplete while channel hopping and do not measure total packet loss, channel utilization, or prove interference. Packet payloads are not stored.

The same page can import explicit radar-detection messages pasted from a router system log. It stores the source and reported timestamp without guessing missing years/time zones, ignores ordinary channel changes and negative detections, and deduplicates repeat imports. These are router-reported events, not independent RF confirmation. Automatic router syslog ingestion is not connected. A 2.4 GHz-only adapter cannot monitor the 5 GHz DFS bands; use the router logs or suitable hardware for those events.

The device table shows each stored category with a decorative icon and has a separate **Ping loss** column. Clicking its header sorts all devices, not just the current page; unknown loss is last in both directions. Pagination and automatic/manual refresh preserve the selected ordering. Visibility-window histories also separate replies from loss and support loss sorting.

Wi-Fi details retain bounded header evidence: observed frame types, BSSIDs, requested SSIDs, HT/VHT capabilities, channel when reported, and explicit WPS manufacturer/model/device-name fields when advertised. BSSIDs are matched with already-discovered access-point names. A locally administered address is labeled as possibly randomized and does not provide a reliable manufacturer OUI. AP-to-client data is sufficient AP-role evidence even without a beacon, and can correct a prior `wifi_client` classification. The UI distinguishes radio roles from phone/laptop/IoT categories and does not infer a phone merely from a private MAC or Wi-Fi capabilities.

Click main-table headings in priority order to sort the complete device list. Each additional heading breaks ties in the preceding columns. Click a selected heading again to reverse its direction. **Reset sort** restores the most recently updated devices first and keeps your filters. Text sorts ignore case, times sort by the underlying timestamp, scan counts use answered pings or sightings, and open ports sort by their count. Missing measurements stay last. The Signal sort groups ping times and dBm readings by unit, and Port scan sorts by availability/pending status. Pagination and both refresh modes retain the selected column and direction.

Above the device table, **Last refreshed** shows the local date and time the listed rows were loaded from the server (not the last scan), and **Next refresh** estimates the next automatic update. The estimate moves back while the table is in use, and waits for an open tag menu to close. A failed refresh, or returning to the rows as they were left with Back, keeps the earlier time.

The **IP address** column shows a device's current IPv4 addresses and its most useful current IPv6 address (routable before link-local, stable before temporary), with `+N more` for the rest. Every address seen is stored per device (the 32 most recent are kept) and listed on the device page. Pings and port scans use one address, IPv4 where there is one. The column sorts numerically by the first address shown: IPv4, then IPv6, then none.

A host that answers a ping sweep or SNMP without an ARP entry gets a MAC made up from its IP. When ARP, mDNS or SSDP later shows the real MAC for that IP, the made-up record is folded into the real device: hidden from the table, with its history kept and linked from the device page. This is skipped if the record was last seen over a day earlier, the host names differ, two MACs claim the IP, or one MAC answers for more than eight addresses (proxy ARP). Records that are seen by themselves again reappear. Devices with several real MACs (Wi-Fi and Ethernet, changing private addresses) are only suggested as similar, never folded automatically.

Click the icons under **Tags** in the device table or use **Tags** on the device page. Each selection saves immediately. Select **Not set** to clear all tags. Removing the last tag also restores **Not set**. Existing statuses become the first tag. Sorting uses the first tag, while filters and alert rules match any selected tag.

On the device page, run **Identify services** and expand **Reply preview** under **What it said** for a text response. The database stores up to 2 KiB of each reply, including unredacted headers and any cookies. Earlier scans have no previews. Binary responses may only have a summary.

In the device table, signal and ping loss have one decimal below 20 and none from 20 up (`-85 dBm`, `60 ms`, `15.3 ms`); halves round away from zero. Loss reads `0%` or `100%` only if exactly none or all replies were missing, otherwise `<0.1%` or `>99%` at the edges. Hovering shows the more precise value, and sorting uses it.

Web request errors include the local date/time, the operation, HTTP method and API path, and HTTP status when available. Query strings and submitted form data are omitted. Progress-poll failures keep their initial failure time until recovery; refresh errors clear after a successful retry. Notes/photo failures remain visible long enough to copy for troubleshooting.

### Alerts

Open a device to review [presence evidence, Bluetooth privacy and battery tracking](docs/device-identification.md#battery-history).

**Known device returns after a long absence** is off by default. In Alerts, open its
options to set the minimum days away and optionally restrict it by tag or MAC address.
Both filters apply when supplied. An existing sighting and a new visibility window are
required. Collector downtime does not count and enabling does not replay earlier returns.

For optional follow-up, choose how many days to watch each returning device (default 30)
and the absence threshold (default 5 minutes). A temporary watch uses the rule's channels
and has no cooldown. It ends automatically. On the device page you can stop it or save
it as a permanent watch. Existing arrival watches handle the return themselves. Manual
watches are never overwritten. Disabling follow-up or the rule ends its temporary watches.

Bluetooth details label the Google Fast Pair service and distinguish a three-byte model ID
advertisement from a company identifier. Net Sentry does not store the raw payload or
infer battery charge, ownership or product model from the company ID.

**Preview frequency** on an alert uses the last 24 hours, 7 days or 30 days.
Scanner failures, possible evil twins, internet outages, DSL sync and quality,
router changes and resource alerts run against retained observations with your
unsaved options and fresh alert memory. The preview sends nothing and keeps no
settings. It uses at most the latest 2,500 observations, and divides the count
by the requested days, including gaps. Wi-Fi history uses current security
and trust labels once per visibility window. Other alert types show recorded
frequency only because their historical inputs are incomplete.

The **Alerts** page (button above the device table) has a switch for each event, a switch that pauses all, default channels, and per alert its options, channels, priority, repeat limit and a test button. All alerts start switched off.

| Alert | Fires when | Needs |
|---|---|---|
| New open port | a scan finds a port that was not open before; risky ports get high priority | `port_scan.enabled` for automatic rescans, otherwise manual scans |
| Unknown device joins the LAN | an unrecognised MAC is new in ARP, IPv6 neighbour, mDNS or SSDP results, or returns | LAN scanners |
| Possible ARP spoofing | changed gateway, duplicate or alternating IPv4 claims, or gratuitous ARP bursts | `scan.arp_enabled` |
| Possible evil twin | your SSID comes from an unknown BSSID, or with weaker encryption | Wi-Fi scanning |
| Suspicious device visible | a device with a matching tag becomes visible | tags set in the table |
| Unknown nearby device lingers | a recently discovered nearby device stays or keeps returning | Windows nearby discovery |
| Nearby device leaves | discovery misses a device for the chosen time | Windows nearby discovery |
| Scanner keeps failing | an enabled scanner fails several times in a row or goes silent | – |
| Internet quality degraded | sustained ping loss, average latency or jitter per destination | Independent checks |
| Ping loss or latency jumps | the router or a watched device gets much worse than its usual | `scan.network_ping_enabled` |
| Internet down and back | the router has no internet connection or does not answer; "back" gives the duration | FRITZ!Box |
| DSL resync or lower rate | the line syncs again, or slower than usual | FRITZ!Box with DSL |
| DSL line quality | CRC errors rise or the noise margin falls | FRITZ!Box with DSL |
| New opening to the internet | a new port forwarding (also via UPnP or PCP; IPv4 only) or remote access switched on | FRITZ!Box |
| DNS server changed | DNS of the router, of what it hands out, or of this computer changes | FRITZ!Box or just this computer |
| Second DHCP server | a client chooses a DHCP server that is not the known one | `identification.dhcp_listen` |
| Public IP changed | the router gets another public IPv4 address | FRITZ!Box |
| Router restarted or updated | uptime drops or the firmware changes | FRITZ!Box |
| Mesh repeater offline | a mesh slave has no connected link | FRITZ!Box mesh |
| Device joins the guest network | a guest host becomes active | FRITZ!Box |
| Known device returns after a long absence | a previously seen device returns after 14 days of observed absence by default | visibility and collector history |
| Server, NAS or printer offline | a device with that tag or category is missed | LAN scanners |
| Daily digest | low-priority alerts arrive as one message a day | – |

Alerts are evaluated by the collector after each scan and delivered by the web server, so both must run. While **New open port** is on and automatic port scanning is enabled, devices are scanned again every 24 hours (configurable); such a rescan keeps ports it does not probe and changes nothing if no port answers. The FRITZ!Box is asked once per scan, and only what the enabled alerts need (see docs/routers.md for access). After a refused login it is left alone for 30 minutes. A failed alert push is retried for 10 minutes. These alerts are hints: ARP spoofing can look like a replaced router, and an evil twin that copies BSSID and encryption exactly is not detectable this way.

### Internet quality and adapters

Open **Internet → Internet quality** for TCP failure rates, ICMP echo loss, round-trip times and jitter over the last hour, day, week, month or a custom range of up to 90 days. The local adapter list includes active addresses, MACs and link speeds where available. Wi-Fi history resolves MAC aliases from recorded mesh identities per router. Unknown access points do not count as roaming.

With independent connectivity checks enabled, every 10 seconds the collector also sends one IPv4 ping to each configured check destination (first router if its URL uses an IPv4 address, Cloudflare, Google and Quad9). Missing commands and unsupported addresses are excluded. Echo filtering can look like packet loss. A TCP failure can reflect an unavailable service. A working router with all external checks failing suggests an upstream issue but cannot identify its cause.

The collector keeps detailed measurements for seven days and hourly counts and latency distributions through 90 days. Historical TCP periods before this upgrade are apportioned across time buckets. Unobserved gaps are excluded. P95 uses nearest rank. Jitter averages the absolute difference between consecutive successful pings, excluding missed checks and gaps. **Alerts → Internet quality degraded** is opt-in. It checks each destination during discovery, using a five-minute window by default. Thresholds, cooldown, router inclusion and recovery notifications are configurable.

### ARP ownership history

Enable **Possible ARP spoofing** in Alerts. **Security → ARP history** shows the last 500
ownership records, including the first observation, changes, stale entries and announcements.
Resetting this rule's memory clears that history. Each discovery cycle can take one six-second
sample of up to 4,096 ARP frames across Windows adapters with IPv4 gateways (the default interface on other systems). This needs packet capture access
(Npcap on Windows). No packet bodies are saved. The table check still runs when sampling fails.
Packets outside this window or outside the collector's view can be missed.

A gratuitous ARP announcement or broadcast reply can be legitimate. Five announcements
from one MAC for one IP in a sample trigger a warning by default. Windows cache entries are
unconfirmed, and explicitly stale Linux entries cannot replace a gateway. A direct reply proves
a claim was observed, not who sent it. Critical, suspicious and informational findings cap the
configured phone priority at 5, 3 and 1. Recent router reboot or outage evidence can lower the
severity of a matching AiMesh takeover. Mesh identities come from the configured router's
port inventory during the previous day. They are never automatically trusted.

To restrict allowed gateway owners, copy the interface and gateway from history and enter
one verified mapping per line, for example `eth0@192.0.2.1=02:00:00:00:00:01`.
On Windows copy the adapter GUID and IPv4 subnet from the history. This survives DHCP changes within that subnet. Legacy IP-based entries still match their original IP only. Review trust after adapter or network changes.
Networks using the same interface identifier and gateway IP share a scope. A MAC address
can be imitated. Verify mappings independently before adding them.

### Internet history

With a FRITZ!Box under `routers`, the **Internet** page (and each device's page) shows history with graphs:

- **Line:** sync and attainable rates, noise margin, attenuation, errors, measured throughput, outages, reconnects and resyncs.
- **Wi-Fi per device:** signal, band and link rate; the current values are also in the Signal column of the device table, for 15 minutes after a reading. That column still sorts by ping or scanned signal.
- **Wi-Fi details:** a client's Wi-Fi generation and standards (a/b/g/n/ac/ax/be), channel width, spatial streams, encryption (WPA2/WPA3) and MLO, 11k and 11v support; for the FRITZ!Box, its repeaters and networks found by the Wi-Fi scan also the channel, utilization, noise floor and client count per band over time. The statistics page shows how busy each band is and what the networks nearby use. STBC, LDPC, PMF and MU-MIMO of a client are not in the FRITZ!Box's mesh data.
- **Traffic per device:** hourly download and upload, with a cross-check of the router's own total.
- **Traffic prioritization:** the upload in four priority classes, and which devices were prioritized when.

Every chart has a tooltip (pointer or arrow keys) and a table. Collection, retention and limits: see [docs/routers.md](docs/routers.md#what-is-polled-for-the-history-fritzbox). The synthetic demo has a month of made-up history.

### Linux nearby discovery

On Linux, Nearby devices can show Wi-Fi Direct peers reported by NetworkManager.
The feature defaults to off. To opt in, set `scan.linux_nearby_interface` to the
`wifi-p2p` interface listed by NetworkManager and set `scan.linux_nearby_enabled`
to `true`. Restart the collector to apply changes. Each cycle requests eight
seconds of peer discovery. This can transmit discovery requests and contend
with a Wi-Fi connection. It does not pair or join a group. Only peers with
a fresh NetworkManager sighting are stored. No monitor mode is required.
Windows Connect Now remains Windows-specific.

### Reviewing selected Bluetooth records

Select two or more Bluetooth rows and choose **Review Bluetooth merge**.
The first selected Bluetooth record is the initial target. **Keep this instead**
changes the target. Compare up to 100 Bluetooth records, including records with
different names and vendors. Other device types are skipped. Select the records
to fold into the target and confirm after reviewing their sightings. Overlapping
sightings block a merge. The review alone changes no records.

**Address timeline** shows the latest 400 sighting windows in the comparison.
Each chain has a separate overview lane. Select a bar for the exact local times,
signal range, gap and differences between address records. Use **Next property
change** to skip repeated details or **Compare with** to pick a reference.
Advertisement fields accumulate per address, so differences cannot establish
the exact time a service appeared or disappeared. Reviewing the timeline
does not merge anything.

### Windows nearby discovery

The **Nearby devices** page has a **Test discovery now** button. It listens for 45 seconds, stores nothing, and lists every endpoint heard (also those a normal scan drops), the Wi-Fi adapter, its driver's Wi-Fi Direct support, radio switches, services and `DIRECT-…` networks (which printers often use). The same report is available without the server: `powershell -ExecutionPolicy Bypass -File src\data\windows_nearby.ps1 -Diagnose -ClassicBluetooth`.

Discovery also works when Net Sentry runs in WSL: it starts Windows PowerShell and uses the Windows radios. It does not work in a container without access to PowerShell.

Enable `scan.windows_nearby_enabled: true` on Windows to watch WCN and Wi-Fi Direct endpoints. Set `scan.bluetooth_enabled: true` to also watch Classic Bluetooth and enable the periodic Classic Bluetooth device-list scan. Classic Bluetooth is off by default. BLE is controlled separately by `scan.ble_enabled`. In continuous mode, the watchers stay open between collection cycles and save sightings and diagnostics about every 12 seconds. A one-off scan listens for 12 seconds. The **Nearby devices** page shows advertised names, manufacturers, models, addresses and first/last sightings when Windows confirms an endpoint is present. A paired Classic Bluetooth device counts only while connected, because Windows also reports absent ones as present. Empty reports include Windows event counts to help distinguish silence from events with no confirmed presence.

Discovery does not pair, provision, connect, or change adapter mode. The OS may transmit discovery queries. Phones need to expose discoverable information, so detection and names are not guaranteed. BLE and monitor-mode Wi-Fi observations remain in the main table. OS endpoints are stored separately in `nearby_devices` with hashed Windows endpoint identities; missing MACs are not invented, and observations are not proof of LAN access. Names are device-supplied. Separate protocols or changed IDs can refer to the same physical device. Historical sightings remain after a device leaves.

To be notified when any nearby device becomes visible, open **Notifications** on the Nearby devices page. Choose whether first sightings, returns or both count, how long discovery must have missed a returning device, an optional rate limit, and the channels: pop-up, ntfy with its own or the default topic, webhook or MQTT. Click a device in the table to let it follow that setting, give it settings of its own (these work even with the general setting off), or never be notified about it. Devices found in the same scan share one notification per setting. A device that changes its advertised ID loses its own setting. Failed discovery rounds and time with the collector stopped do not count as missed. Delivery needs the web server running.

This uses built-in Windows PowerShell, .NET and Windows Runtime metadata. The PowerShell script-policy override applies only to the child process. A one-off scan times out after 35 seconds. The continuous helper restarts after 45 seconds without a report. See [Microsoft's protocol enumeration documentation](https://learn.microsoft.com/en-us/windows/apps/develop/devices-sensors/enumerate-devices-over-a-network) and [presence property documentation](https://learn.microsoft.com/en-us/windows/apps/develop/devices-sensors/device-information-properties).

### Production deployment

See the [production readiness guide](docs/production-readiness.md) for the Caddy HTTPS profile, authentication and secret setup, and the [migration guide](docs/database-migrations.md) for upgrading an existing deployment.
