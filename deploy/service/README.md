# Run Net Sentry as a service

These scripts install Net Sentry so it starts at boot and keeps running on its own. It doesn't
depend on a terminal, an editor or Claude Code, and it isn't affected when those are updated or
closed. The installed copy is separate from your development checkout, so you can keep developing
on the same machine.

| | Service | Development |
|---|---|---|
| Code | Snapshot of a commit, in its own folder | Your checkout |
| Python environment | Its own | `.venv` in the checkout |
| Web UI port | **8100** (change with `--port` / `-Port`) | 8000 (`net-sentry`), 8001 (`python -m src.demo`) |
| Database | `/var/lib/net-sentry/net-sentry.db` or `%ProgramData%\NetSentry\data\net-sentry.db` | `net-sentry.db` in the checkout |
| Config | `/etc/net-sentry/config.yaml` or `%ProgramData%\NetSentry\config.yaml` | `config.yaml` in the checkout |

The installers install **committed** code (`git archive` of `--ref`, `HEAD` by default). Commit
first, or pass a branch or tag. Re-run the installer to upgrade: config and data are kept, the new
version is built next to the running one, and the previous version is kept for rollback.

## Linux (systemd)

Needs `uv` and `git`.

```bash
sudo deploy/service/linux/install.sh --port 8100           # install or upgrade from HEAD
sudo deploy/service/linux/install.sh --ref v1.2.0          # install a tag or branch
systemctl status net-sentry                                 # state
journalctl -u net-sentry -f                                 # logs
sudo systemctl restart net-sentry                           # after editing /etc/net-sentry/config.yaml
sudo deploy/service/linux/uninstall.sh [--purge]            # remove (keeps config and data unless --purge)
```

The service runs as the unprivileged `net-sentry` user. It gets the `CAP_NET_RAW` and
`CAP_NET_ADMIN` capabilities, plus the `bluetooth` group if it exists, so ping, ARP and Wi-Fi interface
control work without full root. Monitor mode and some Bluetooth tools may still need root; use
`--run-as-root` if a scanner reports permission errors.

### WSL

Inside WSL the service only runs while the WSL virtual machine is running, and Windows shuts the VM
down when no Windows program is using it. WSL also only sees a virtual network adapter, so Wi-Fi
and Bluetooth scanning are much more limited than on Windows itself. On a Windows computer, prefer
the Windows installer below.

## Windows (Scheduled Task)

Needs Python 3.13 or newer installed for all users. Git is optional; without it the working tree is
copied. Run from an **elevated** PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File deploy\service\windows\install.ps1 -Port 8100
# From WSL files:
powershell -ExecutionPolicy Bypass -File \\wsl.localhost\Debian\home\me\net-sentry\deploy\service\windows\install.ps1
```

This registers the `NetSentry` task. It starts at boot as SYSTEM, before anyone logs in, restarts
every minute if it stops, and has no time limit. Add `-AtLogon` to run it as yourself after you log
on instead, which some per-user discovery features need.

```powershell
Get-ScheduledTask NetSentry | Get-ScheduledTaskInfo                              # state
Get-Content $env:ProgramData\NetSentry\data\service.log -Wait -Tail 50           # logs
Stop-ScheduledTask NetSentry; Start-ScheduledTask NetSentry                      # restart after editing config.yaml
powershell -ExecutionPolicy Bypass -File deploy\service\windows\uninstall.ps1 [-Purge]
```

### Windows log retention

The scheduled task starts `python -m src.service_log --continuous` from the data directory. This entry point
owns the output file, rotates at 10 MiB by default and keeps `service.log.1` through `service.log.5`
(newest first). Set `NET_SENTRY_LOG_MIB` (1–1024) and `NET_SENTRY_LOG_BACKUPS` (1–100) in the task
environment to change those limits. Startup diagnostics go to `launcher.log`, replaced at each launch.
If rotation fails, close any viewer holding the file open and check **Operations** for log errors.

For an existing installation, stop the task, archive its old log privately and update the launcher.
Redirect launcher output to `launcher.log` so Windows can rename `service.log` during rotation.
Keep existing configuration, data paths and credential handling intact.

## Developing while the service runs

- **Web UI:** use different ports. The service uses 8100, development uses 8000 and the synthetic
  demo uses 8001. Both installers refuse to start if the chosen port is taken.
- **Data:** the service never reads your checkout's database or `config.yaml`, and development
  never touches the service's data.
- **Scanners:** if you run a development collector (`net-sentry --continuous`) at the same time,
  both will scan. ARP, ping, mDNS and SSDP scanning can safely run twice. Monitor mode, Bluetooth
  adapters and full port scans can interfere with each other. For UI work, use the synthetic demo
  (`python -m src.demo --output .cache/demo-1 --serve`), which runs no scanners. Or disable the
  scanners you don't need in your development `config.yaml`.
- **Upgrading:** commit your work, then re-run the installer. The service restarts on the new
  commit.
