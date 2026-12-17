# Router client lists

Phones, tablets and laptops use private (randomized) Wi-Fi MAC addresses, so the manufacturer prefix tells
nothing about them. Your router knows them anyway: it shows the hostname each device sent and any name you gave
it in the router's interface. Net Sentry can read that client list and use it to name devices (evidence source
"Router client list"; names you typed in the router win over names devices report).

Supported:

| `type`     | Routers                                                              | Interface                    |
|------------|----------------------------------------------------------------------|------------------------------|
| `fritzbox` | AVM FRITZ!Box (7690 and other models with TR-064) | TR-064 (SOAP, digest auth)   |
| `asuswrt`  | ASUS routers on Asuswrt / Asuswrt-Merlin, incl. ZenWiFi AX (XT8) and AiMesh | Web API (`login.cgi`, `appGet.cgi`) |

## Configuration

```yaml
routers:
  - type: fritzbox
    url: http://fritz.box:49000      # or https://fritz.box:49443
    username: net-sentry
    password_env: FRITZBOX_PASSWORD  # read the password from this environment variable
  - type: asuswrt
    name: ZenWiFi                    # optional label for logs and device pages
    url: https://192.168.50.1:8443   # the address of the web interface
    username: admin
    password_env: ASUS_PASSWORD
    verify_tls: false                # default; routers use self-signed certificates
    timeout_seconds: 10
```

`password: ...` works too, but keep passwords out of the config file where you can (`password_env`).
Passwords and session tokens are never logged.

## AVM FRITZ!Box

1. **Home Network > Network > Network Settings**: tick **Allow access for applications** (TR-064) and apply.
2. **System > FRITZ!Box Users**: add a user for Net Sentry (recommended) with the permission
   **FRITZ!Box settings**. Other permissions are not needed.
3. URL: `http://fritz.box:49000` (or the box's IP address with port 49000), or the TLS port
   `https://fritz.box:49443`. These are the TR-064 ports, not the web interface.

The host list includes devices that were seen recently but are offline now. Names are the ones shown under
**Home Network > Network**; rename a device there and Net Sentry picks the name up. Names the box generates for
devices without a hostname (`PC-192-168-178-20`) are ignored. The FRITZ!Box host list does not say which Wi-Fi band
a device uses, only "Wi-Fi", "LAN", "Powerline" or "Guest Wi-Fi".

Errors: *login failed (HTTP 401)* means wrong user/password, application access switched off, or a user without
the "FRITZ!Box settings" permission. *UPnP error 606* means the user lacks the permission.

## ASUS (Asuswrt, ZenWiFi, AiMesh)

1. Use the administrator account of the web interface (ASUS routers have only one).
2. URL: the address you use for the web interface, e.g. `http://192.168.50.1` or `https://192.168.50.1:8443`
   (**Administration > System > Local Access Config**). On an AiMesh system use the main router; its client list
   includes devices connected to the nodes.
3. Names set under **Network Map > Clients** (the client's name field) are preferred over hostnames.

**Only one administrator session at a time.** ASUS firmware allows a single logged-in administrator. Each query
logs in, reads the list and logs out, which can end a web interface session open in your browser (and the browser
session can make a query fail). The collector therefore reads each router at most every 10 minutes, whatever
the scan interval; still expect to log in again in the browser occasionally. Too many failed logins lock the login for a few minutes.

ASUS routers sometimes show one name for several devices (names they learned for an address or an earlier
device). A name the list shows for devices of different makers is therefore not used as a device name; it is
only mentioned in the details. A name shared by devices of one maker (two Apple devices called "iPhone") is used.

Connection types come from the router's radio number: "LAN", "Wi-Fi 2.4 GHz", "Wi-Fi 5 GHz",
"Wi-Fi 5 GHz-2/6 GHz" (second 5 GHz radio on tri-band models such as the XT8, 6 GHz on Wi-Fi 6E/7 models) and
"Guest Wi-Fi".

## Test the setup

```sh
FRITZBOX_PASSWORD=... ASUS_PASSWORD=... python -m src.routers --config config.yaml
```

prints each router's clients (online first), or what went wrong, and exits with 1 if any router failed. `-v`
shows debug logging. Names marked "(ignored)" are placeholders that will not be used as device names.

## Raw dump (what does my router report?)

```sh
FRITZBOX_PASSWORD=... python -m src.routers --config config.yaml --dump
```

saves, per configured router, a file `router-dump-<router>-<time>.json` with the router's raw answers to a fixed
list of **read-only** queries (status, DSL line, internet connection, traffic counters, Wi-Fi and host lists, mesh
topology; ASUS: client lists, AiMesh nodes, WAN, load, firmware). Queries the model does not support are listed
as failed, which is useful too. It never asks for Wi-Fi passwords, configuration exports, phone books, call lists
or user accounts. On ASUS it logs in once for the whole dump.

Without a config file, for one FRITZ!Box (asks for the password):

```sh
python -m src.routers --fritzbox http://fritz.box:49000 --user NAME --dump --out ~/fritzbox-dump
```

Masking works by allow-list: numbers (long ones only in counter, rate and time fields), dates, private IPv4
addresses and short values of technical fields (status, type, standard, model, firmware) are kept. Everything
else is replaced: MAC addresses keep their manufacturer half (`DC:E5:5B:00:00:07`), names, SSIDs, serial numbers
and user names become `name-01`, other text `text-01` (the same value always gets the same placeholder), public
IP addresses `public-ip-1`, unique-local and link-local IPv6 addresses with a device part `local-ip-1` and
`link-local-ip-1`. Session ids are removed. Private IPv4 addresses and manufacturer prefixes stay, so still look
through the file before sharing it. The event log is left out; with `--include-log` its text is **not** masked
apart from addresses. `--unmasked` keeps everything, for local use only; `--out DIR` chooses the directory. A
failed login stops the dump at once, so a typo does not get the user blocked.

## What is polled for the alerts

Only what the enabled alerts need: connection, uptime and DSL line every scan; port forwardings, remote access,
DNS, mesh and guest list every five minutes. All are read-only. With `router_history.enabled: false` and no
router alert switched on, nothing extra is asked.

## ASUS Internet and alerts

When an ASUS router is configured, Net Sentry reads its status at most every five minutes. The Internet
page shows WAN connection and traffic history, the reported WAN type, firmware and uptime, and router
CPU and memory use. AiMesh status shows the online count among the devices reported by the router.
Download and upload rates and CPU use need two samples because the router reports cumulative counters.

The Internet page also shows Ethernet link status and negotiated speeds on the main router and on
AiMesh nodes that report port data. Link changes are timed at the first poll that observes them.
Wired clients are listed by node when it is reported. The port table only names a client if the
firmware identifies it on that physical port.

Connected Wi-Fi devices show AP signal, band, SSID, negotiated rates and connection duration. The
access point is resolved against the node's reported MAC and radio addresses. If the monitor-mode
adapter also heard the device, its RSSI is shown separately as Probe signal. The AP and probe are at
different locations and can report different dBm values. Device pages retain the AP measurements
over time and show the latest recent probe reading.

ASUS readings support alerts for WAN outages and address changes, DNS changes, router restarts and
firmware changes, an offline AiMesh device, and sustained high router CPU or memory use. Enable the
alerts you want on the Alerts page. Firmware can omit individual readings, so a missing reading is left
blank and does not trigger an alert.

## What is polled for the history (FRITZ!Box)

On by default whenever a FRITZ!Box is configured, independent of alerts, and read-only:

| How often | What | TR-064 |
|---|---|---|
| Every scan | connection, uptimes, DSL rates, margins, attenuation and error counters | `GetStatusInfo`, `WANDSLInterfaceConfig` |
| Every scan | measured throughput, byte totals | `GetCommonLinkProperties`, `GetTotalBytesReceived/Sent` |
| Every scan | upload in four priority classes | `X_AVM-DE_GetOnlineMonitor` |
| Every 5 minutes | Wi-Fi signal and link rate, byte counters and the router's latency measurement per device | `X_AVM-DE_GetMeshListPath`, `X_AVM-DE_GetWLANDeviceListPath` |
| Every 5 minutes | prioritized devices | `X_AVM-DE_GetHostListPath` |

```yaml
router_history:
  enabled: true
  line_days: 90      # 0 = forever
  wifi_days: 30
  traffic_days: 400  # also prioritization periods
```

What to know when reading the charts:

- The first reading of a byte counter is only a starting point, so traffic starts one poll (5 minutes) after the
  first. A counter that went down was reset and adds nothing.
- Traffic per device is internet traffic as the router counts it, not traffic inside the LAN.
- The link rate is what Wi-Fi negotiated, not a measured speed. A Wi-Fi 7 device with several links at once is
  shown with all bands and the rate of its fastest link, not their sum.
- Priority classes exist for the upload only; the router reports no split for the download. Which devices were
  prioritized needs firmware that reports `X_AVM-DE_Priority` or `X_AVM-DE_TrafficPrioritization...` (AVM documented
  the latter in June 2026). Its last 24 hours are backfilled on the first poll.
- The public IP address is not stored. The history does hold when devices were online and how much they transferred:
  treat the database accordingly.

## Adding another router type (contributors)

1. Create `src/routers/<type>.py` with `fetch_clients(router: RouterConfig) -> list[RouterClient]`. Use
   `src.routers.base.http_request` for HTTP: it checks the URL scheme, applies `timeout_seconds` and `verify_tls`,
   limits the response size and turns network and HTTP errors into `RouterError`. Pass `auth_hint` with what the
   user must enable or check on the router. Normalize MACs with `src.oui_lookup.normalize_mac`, prefer
   user-assigned names over hostnames, and log out if the router has sessions.
2. Register it in `FETCHERS` in `src/routers/__init__.py`, add the type to `ROUTER_TYPES` and the default label in
   `RouterConfig.label` (`src/config.py`).
3. Add tests with recorded sample responses to `tests/test_routers.py` (no real network; patch
   `src.routers.base.build_opener`) and a section to this page.
