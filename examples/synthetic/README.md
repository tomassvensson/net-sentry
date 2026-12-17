# Synthetic development data

Everything in [dataset.json](dataset.json) is generated from code, constants and a seeded random number generator. It is not an export or anonymization of a real collection. No real database, configuration, interfaces, OUI cache or device discovery is read. The checked-in sample uses seed `42`, 96 devices and the fixed UTC anchor `2025-01-15T12:00:00+00:00`.

All MACs are generated locally administered unicast addresses starting with `02:`. All device IPs come from the documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24` ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)). Hostnames use `.example`. Names, SSIDs, Windows endpoint IDs and router messages are invented. Familiar vendor labels are marked **simulated** and deliberately assigned independently of MAC prefixes; they do not establish the manufacturer of these synthetic MACs. Existing public OUI data in `src/data/` can be used separately for vendor lookup tests.

The [Internet page](http://localhost:8001/internet) combines simulated router health, traffic, outages and prioritization with three mesh nodes, Ethernet link changes, wired clients and Wi-Fi clients. Some devices have both AP and probe readings. The generator builds these tables locally from the synthetic devices and anchor time when it creates the UI database. This works with `--no-simulation` too. Use the default current anchor to see fresh signal readings. Collector replay is separate.

## Run the real UI without hardware

Install the project's normal Python dependencies, then run from the repository root:

```sh
python -m src.demo --output .cache/demo --serve
```

Open **http://localhost:8001/**. This starts only the web server, with an isolated SQLite database and configuration. It does not start any collectors. A visible banner identifies synthetic data; mutation requests, including manual port scans, are blocked. The exceptions are the device status (known, guest, suspicious, …), device and nearby notification settings and dismissing notifications, which only change the throwaway demo database.

While serving, the demo simulates a running collector and two devices that keep coming and going (**Demo Unknown 003**, present 6 min / away 6 min, and **Demo Tv 006**, present 4 min / away 8 min), so presence notifications can be tried: turn them on for one of these devices with thresholds of 2–3 minutes. The other devices stop being seen when the demo starts. On the Nearby devices page, **Demo Nearby Device 2** is present 3 min and away 6 min, so nearby notifications can be tried with their default settings. Pass `--no-simulation` for a static snapshot. The production database and collector on port 8000 are untouched. Stop the demo with Ctrl+C.

The output directory must be new; the command refuses to overwrite existing files. Use another directory for another run:

```sh
python -m src.demo --output .cache/demo-seed-123 --seed 123 --devices 200 --serve --port 8002
```

The default time anchor is now, so relative ages look useful. Use `--anchor 2025-01-15T12:00:00+00:00` for reproducible timestamps. Generated files include `dataset.json`, `demo.db` and a minimal `config.yaml`. Share the generated JSON and source; runtime database files remain ignored by Git.

The snapshot includes 96 devices, 611 visibility windows (ten weeks of weekly presence patterns for the first six devices, for the presence calendar), six collector runs separated by synthetic outages, a mix of device statuses, names missing/long enough to exercise layouts, known/unknown simulated vendors, radio signal and ping readings, ping loss and missing measurements, open/closed/unscanned ports, deferred scan requests, seven nearby endpoints, three capture summaries and one explicitly synthetic radar report.

## Exercise collector processing without hardware

The `collector_cycles` section contains three rounds of Wi-Fi AP, monitor-mode Wi-Fi client, Bluetooth, ARP, mDNS, SSDP and SNMP-plugin observations. The first two rounds are one minute apart; the third follows a gap long enough to open new visibility windows. A Bluetooth device is absent from the middle round. Replay them through the production upsert and visibility-window code:

```sh
python -m src.demo --output .cache/demo-replay --replay --serve
```

Replay mode shows the seven replayed devices rather than the larger UI snapshot. Port scanning and alert integrations remain disabled. No discovery, DNS lookup, ping, OUI download or network probe is used to construct or replay the generated input.

In tests, obtain the normal typed collector result container directly:

```python
import json
from pathlib import Path
from src.demo import collector_scan_data

dataset = json.loads(Path("examples/synthetic/dataset.json").read_text(encoding="utf-8"))
scan_data = collector_scan_data(dataset, cycle=0)
assert scan_data.wifi_networks
assert scan_data.bt_devices
assert scan_data.mdns_devices
```

`raw_samples` also supplies generated Windows `netsh`, Windows ARP, Bluetooth JSON and SSDP response text for parser tests. Stub vendor lookups and the SSDP parser's ARP lookup to keep raw parser tests offline; `tests/test_demo.py` demonstrates this. These are representative synthetic inputs, not a complete simulation of driver errors, packet captures, timing, protocol negotiation or every platform's output. The tests also demonstrate replay, deterministic generation, address restrictions and isolation.

## Regenerate the checked-in sample

```python
import json
from pathlib import Path
from src.demo import generate_dataset

Path("examples/synthetic/dataset.json").write_text(
    json.dumps(generate_dataset(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
)
```

`generate_dataset()` defaults to the fixed anchor and never reads your local environment. A fresh seed changes invented data; it does not draw from real observations. Publishing this fixture does not establish that unrelated files, logs, screenshots or databases in a working tree are safe to publish.
