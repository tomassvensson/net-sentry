# Changelog

All notable changes to **Net Sentry** are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **Identify services** (device page and bulk action): connects to each open TCP port, reads what the service says first (SSH, FTP, SMTP, POP3, IMAP, Telnet, VNC, MySQL) or sends the smallest request that suits it (`GET /`, a TLS handshake, Redis `PING`, an RDP connection request) and shows service, product and version, the first line or page title, login realm and the TLS certificate (subject, issuer, self-signed, expiry). SMB on port 445 reports the dialect (SMB 2.0.2 to 3.1.1, or the old SMB 1) and whether signing is required. UDP ports that answered are asked too: the SNMP system description, NTP version and stratum, the NetBIOS machine name and workgroup, the SSDP server, the services an mDNS device offers, DNS recursion, TFTP and WS-Discovery. It only reads and never logs in (`port_scan.probe_timeout_seconds`, `probe_workers`).
- UDP port scans, kept apart from the TCP ports: **Scan UDP ports** probes a shortlist of services with a real request (DNS, DHCP, TFTP, NTP, NetBIOS, SNMP, IKE, SSDP, STUN, WS-Discovery, NAT-T, mDNS, CoAP, WireGuard; `port_scan.udp_ports`), **Full UDP scan** all 65,535 ports. A port that answers is open; one that stays silent is shown as open or filtered (UDP cannot tell the two apart; a full scan lists only ports that answered). Available on the device page and as bulk actions.
- A port scan asks whether to merge with the known open ports or replace them (`mode=merge|replace` in the API).
- Keyboard: u goes up a level; in the device table Up/Down highlight, Space or x tick, Enter opens, s sets the status, Esc clears; / searches, r refreshes and g then a letter opens a page.
- Wi-Fi details: the device page of a FRITZ!Box Wi-Fi client shows its Wi-Fi generation (4 to 7) and standards (a/b/g/n/ac/ax/be), channel width, spatial streams, encryption (WPA2/WPA3) and MLO, 11k and 11v support. The FRITZ!Box, its repeaters and the networks found by the Wi-Fi scan show the same per band, with charts over time of channel utilization, noise floor, clients, signal, channel and width (scans read these from `iw`: HT/VHT/HE/EHT, channel width, BSS load, SAE and protected management frames; `netsh` gives radio type and BSS load). The statistics page has a radio-environment section: utilization per band, and networks nearby per channel and generation. STBC, LDPC, PMF and MU-MIMO of a client are not reported in the FRITZ!Box mesh data.
- The Internet page charts every DSL error counter the FRITZ!Box offers over TR-064: severely errored seconds and the corrected errors at the exchange are new.
- Bluetooth inspection remembers the permission: ticking "I own this device or have permission to inspect it" is kept for that device, so the box is ticked next time (untick it to be asked again). Select devices in the main table and use **Allow inspection** or **Ask before inspecting** to set it for all of them at once; inspecting selected devices that are all allowed no longer asks. `scan.ble_inspection_allowed_by_default: true` treats every device without its own decision as allowed, for a place where nobody else's devices are in range.
- The FRITZ!Box's own latency measurement to each device (mesh `rt_latency`) is kept at the router's time and charted on the device page, with how it compares with Net Sentry's ping time (the unit is not documented).
- Bluetooth devices that change their random address keep one record: while scanning, a new address with the same name, vendor and advertisement that appears shortly after such a device went quiet, at a similar signal, counts as that device; stored records are chained and merged hourly, and old addresses are deleted after 7 days (`bluetooth_merge` in `config.yaml`).
- A Bluetooth device's page lists records with the same name and vendor, tells which were seen at the same time (different devices), chains addresses that hand over to each other, shows all their sightings with signal, and merges a chain or selected records into the device.
- Bluetooth devices: everything an address advertised is kept and added up over scans (company IDs, services, transmit power, and Apple and Microsoft message types such as Find My or AirPods pairing) and is searchable in the device table.
- Statistics page: devices seen over time by kind, Bluetooth devices nearby and per day, weekly heatmaps of devices around and of internet traffic (in the browser's time zone), Wi-Fi signal against ping time and packet loss, the devices with the most loss and slowest replies, which access point and band each device used, clients per access point and band, the busiest devices' traffic, and scanner health (scan duration, results, failed scanners, collector uptime). Scan cycles are now recorded and kept 90 days.
- Select devices in the device table (Shift-click for a range, all devices a filter matches across pages) to hide them until they appear again, show them again, delete them with all their history, scan their ports (also a full scan of several devices in a row), or inspect several Bluetooth LE devices; Bluetooth results are shown, not saved.
- 40 more device statuses (60 in all), e.g. Trusted, Kids, Laptop, Camera, Energy, Spare, Private MAC, Rogue access point and Compromised. The quick picker has three columns and scrolls on small screens. The new warning statuses are part of the default status lists of the unknown-device and suspicious-device alerts.
- README table of the optional extras (`dev`, `monitor`, `postgres`, `observability`, `tracing`).
- Filter the device table by text, status, type, category, last seen, open ports, IP address and notifications. Filters can be saved under a name, and one saved filter can be the default the table opens with.
- Ping time and packet loss charts on a device's page, kept for `ping_history.days` (180 by default). Stored per 5 minutes, merged into hours after a week.
- Browser login/logout with HttpOnly same-site session cookies.
- Cross-cutting security regression coverage for auth, CSRF, CORS, CSP,
  trusted hosts, protected docs/metrics, and uploads.
- Packaged Alembic environment and isolated wheel-install smoke test.
- Production-readiness review with threat model, resolved findings, residual
  risks, and verification contract.
- Hard ping-sweep target limits and lazy bounded SNMP subnet iteration.
- Configurable data directory for authenticated device photos.
- Universal cross-platform `uv.lock` plus a lock-enforced multi-stage runtime
  image and CI installation path.
- Production Caddy Compose profile with automatic HTTPS, isolated proxy
  networking, file-backed authentication secrets, and end-to-end coverage.

### Security
- Docker Compose no longer ships default PostgreSQL, pgAdmin and Grafana passwords: set them in `.env` (see `.env.example`). The `postgres` profile will not start without them.
- CI and the Docker image install exact dependency versions from a committed `uv.lock`, using wheels only in the image. Third-party GitHub Actions are pinned to commit SHAs.
- The generated systemd unit, which contains `DATABASE_URL`, is no longer world-readable.
- Replaced `python-jose` with `PyJWT` for JWT handling: `python-jose` (PYSEC-2026-4298) and its `ecdsa` dependency (PYSEC-2026-1325) have no fixed release. Existing tokens remain valid.

### Changed
- Safe listener default changed to `127.0.0.1`; non-local exposure must be
  explicit and pass configuration validation.
- Authenticated startup now requires strong JWT secrets, bcrypt cost 10+,
  active users, exact CORS origins, and trusted hosts.
- Replaced `python-jose` with PyJWT to remove the unmaintained `ecdsa`
  dependency, and raised vulnerable HTTP/parser dependency minimums.
- Aligned package and requirements metadata for core OpenTelemetry support,
  upgraded its FastAPI instrumentation, and moved tests to `httpx2`.
- Dashboard and timeline no longer execute third-party CDN JavaScript.
- Main UI CSP now uses per-request script nonces.
- Docker runs non-root/read-only with all capabilities dropped and localhost
  port publishing by default.
- Production Caddy runs non-root/read-only and retains only the bind-service
  capability required by its pinned official binary.
- Forwarded headers are opt-in and trusted peers are validated as explicit IP
  addresses or CIDR networks.
- CI security, integration, E2E, packaging, DAST, and image-scan jobs are
  blocking.
- CI now executes both real-PostgreSQL and full Docker Compose integration
  suites; unit jobs explicitly exclude browser tests.
- Alembic is the schema source of truth after one-time legacy bootstrap.

### Fixed
- Runtime configuration is applied before API traffic in both launch paths.
- Dashboard, fragments, media, metrics, and API documentation follow the same
  authentication policy as REST endpoints.
- Cookie-authenticated mutations send and validate CSRF tokens; bearer requests
  remain usable without browser CSRF state.
- Photo uploads validate content signatures, size, extension consistency, and
  use unguessable filenames outside the package tree.
- CSV exports neutralize spreadsheet formulas.
- CLI module execution can invoke export helpers reliably.
- Wheel metadata includes templates and migrations.
- API lifespan disposes database engines it creates without taking ownership
  of externally supplied engines.
- Docker Compose integration failures can no longer become skips; the harness
  uses UTF-8 output, dynamic host ports, isolated resources, and verified
  teardown.
- Playwright's local API server now shuts down deterministically.
- Removed settings that never had any effect: `arp.*`, `oui.*`, `alert.sound_enabled`, `database.vacuum_on_cleanup`, `monitor_mode.use_docker` and `monitor_mode.docker_image`. Configs containing them still load.
- Removed `requirements.txt` and `requirements-dev.txt`: `pyproject.toml` and `uv.lock` are the only dependency sources, and the Ansible role installs from `pyproject.toml`.
- GitLab's Windows test job now runs only with `scripts/push-via-gitlab.sh --windows`, cutting the pipeline from about 9 minutes to about 1. GitHub Actions still tests Windows on every push to `main`.
- `config.yaml.example`: `api.auth_enabled` default changed from `false` to `true`.
- `POST /api/v1/auth/token` rate limit tightened from 10/minute to 5/minute.

### Fixed
- Monitor mode: captured devices are now stored, its settings are honoured, channel hopping works, and corrupted frames no longer create bogus devices.
- SNMP and scanner plugins now run, and SNMP works with pysnmp 7. `snmp.target_hosts` and `scan.snmp_enabled` are honoured.
- DHCP lease scanning results are now used.
- Presence monitoring compares times in UTC, so watched devices no longer look gone or present because of the local timezone.
- BLE scanning now runs on Windows and works with the default settings on Linux.
- mDNS and SSDP now query every network adapter, so they find devices on PCs that also have a VPN or virtual adapter.
- Windows: non-English console output no longer breaks scanners or logging, translated `arp`, `route` and `netsh` output is parsed, and the PC's own Bluetooth radio is no longer listed as a device.
- Shutdown takes seconds instead of up to about 2 minutes, and a second signal exits immediately. mDNS scans are about three times faster.
- The `net-sentry` command now works after installing: packages were built without the `src` package or dashboard templates, so it failed with `No module named 'src'`.
- The Docker image now includes FastAPI, Uvicorn and the other project dependencies that were missing from `requirements.txt`, so the API can start in the container.
- Vendor lookups no longer fail silently when scanner threads call `mac-vendor-lookup` at the same time, from a thread running an event loop, or after the event loop it adopted is closed.
- `scripts/push-via-gitlab.sh` no longer exits silently when the GitLab project does not exist yet.
- Resolved build, test and CI deprecation warnings: SPDX `license` field (setuptools >= 77), `httpx2` for the Starlette test client, Alembic `path_separator`, pytest-asyncio fixture loop scope, Lighthouse CI 0.17 on Node 24, and SQLite connections left open by tests.
- CSP header already present in `SecurityHeadersMiddleware` (no change needed).
- Multi-arch Docker image already built for `linux/amd64` and `linux/arm64` (no change needed).
- `ruff-format` hook already present in `.pre-commit-config.yaml` (no change needed).

---

## [0.1.0] — 2025-07-01

### Added
- Initial public release.
- WiFi AP and station scanning via `netsh` (Windows) and `iwlist`/`iw` (Linux).
- Bluetooth device scanning via PowerShell / BlueZ.
- ARP table scanning for network device discovery.
- mDNS service discovery (pure-Python, no zeroconf dependency).
- SSDP/UPnP device discovery.
- NetBIOS name scanning.
- SNMP community scanning.
- IPv6 neighbor discovery.
- Port scanning with human-readable service names.
- Home Assistant device name enrichment.
- OUI vendor lookup with local IEEE CSV cache and auto-update workflow.
- Device fingerprinting with Bayesian confidence scoring.
- MAC address merge logic for randomized-MAC de-duplication.
- FastAPI REST API (`/api/v1/`) with JWT authentication, CORS, and rate limiting.
- HTMX dashboard for browsing devices and visibility windows.
- Device detail, timeline, and label/notes/photo pages.
- Prometheus metrics endpoint (`/metrics`).
- OpenTelemetry tracing support (console and OTLP exporters).
- MQTT event publishing.
- Grafana dashboard provisioning configs.
- Ansible role for automated deployment.
- Alembic migrations for schema evolution.
- Data retention policy and SQLite VACUUM job.
- CSV/JSON export endpoints.
- Trivy container scanning, Bandit SAST, and SonarCloud integration in CI.
- Playwright E2E tests and Lighthouse CI performance scoring.

[Unreleased]: https://github.com/tomassvensson/net-sentry/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/tomassvensson/net-sentry/releases/tag/v0.1.0
