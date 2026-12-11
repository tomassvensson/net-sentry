# Net Sentry — Network Device Visibility Tracker

[![CI](https://github.com/tomassvensson/net-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/tomassvensson/net-sentry/actions/workflows/ci.yml)
[![CodeQL](https://github.com/tomassvensson/net-sentry/actions/workflows/codeql.yml/badge.svg)](https://github.com/tomassvensson/net-sentry/actions/workflows/codeql.yml)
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

Net Sentry continuously or on-demand scans your wireless and wired environment for devices — WiFi access points, Bluetooth peripherals, ARP-visible hosts, mDNS/SSDP services, and IPv6 neighbours — and persists every *visibility window* (who was visible, when, and how strongly) in a local database.

---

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
| **Monitor mode** | Passive 802.11 capture via Scapy, including devices not connected to any network (Linux, with a suitable adapter) |
| **SNMP** | Polls SNMP-capable devices for system description (set `snmp.enabled` and `snmp.subnet` or `snmp.target_hosts`) |
| **Home Assistant** | Enriches device names and areas from HA `device_tracker.*` entities |
| **OUI vendor lookup** | Maps MAC OUI prefix to manufacturer name |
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

## Quick Start

### Prerequisites

- Python 3.13+
- Windows or Linux. Under WSL or in a container on Windows, Net Sentry cannot see your LAN, WiFi or Bluetooth, so run it directly on Windows
- For BLE scanning: Bluetooth turned on, and BlueZ on Linux
- For monitor mode (Linux only): a wireless adapter that supports it + Scapy (`pip install -e ".[monitor]"`). See [Monitor mode](#monitor-mode)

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
  bluetooth_enabled: true
  ble_enabled: true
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
  host: "0.0.0.0"
  port: 8000
  auth_enabled: true      # on in config.yaml.example; off if the key is missing from your config

mqtt:
  enabled: false
  broker_host: "localhost"
  broker_port: 1883
  topic_prefix: "net-sentry"
```

### Monitor mode

Monitor mode also finds devices that are not connected to any network. It only runs on Linux, and most
built-in adapters do not support it. Put the adapter in monitor mode first, then enable the scanner:

```bash
pip install -e ".[monitor]"
sudo ip link set wlan1 down
sudo iw dev wlan1 set type monitor
sudo ip link set wlan1 up
```

```yaml
scan:
  monitor_mode_enabled: true
monitor_mode:
  interface: "wlan1"
  channel_hop: true             # Needs iw and CAP_NET_ADMIN
  hop_interval_seconds: 0.5
  capture_duration_seconds: 30
```

Capturing needs root or `CAP_NET_RAW`. It also picks up devices that are not yours, so check that this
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

Pre-commit hooks run ruff (lint and format), mypy, and bandit before each commit.

```bash
# Install hooks (once per clone)
pre-commit install

# Run all hooks manually against all files
pre-commit run --all-files

# Update hook versions
pre-commit autoupdate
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

# Coverage report
pytest --cov=src --cov-report=term-missing
```

---

## Security

- JWT authentication on the API is **enabled in `config.yaml.example`**, but off if `api.auth_enabled`
  is missing from your config. Keep it on for any internet-facing deployment. Set `NET_SENTRY_JWT_SECRET`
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

> **TODO**: A demo GIF/video (dashboard + new device alert + Grafana panel) will be added here.
> To record one yourself: start the full Docker stack, open `http://localhost:3000`, and use a tool such as [LICEcap](https://www.cockos.com/licecap/) or [asciinema](https://asciinema.org/) to capture a short clip.

---

## ADRs

Architecture decision records live in [docs/adr/](docs/adr/).

For a full architecture description see [docs/architecture.md](docs/architecture.md).

---

## License

[MIT](LICENSE)
