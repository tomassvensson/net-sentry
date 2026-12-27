<#
.SYNOPSIS
    Install or upgrade Net Sentry as a background service on Windows.

.DESCRIPTION
    Copies a snapshot of the repository to %ProgramData%\NetSentry, builds its own
    Python environment there and registers a Scheduled Task that starts Net Sentry
    at boot (before anyone logs in), restarts it if it stops and never times out.
    The installed copy is independent of your development checkout: editing code,
    switching branches or updating tools does not affect it. Re-run to upgrade;
    config.yaml and the data folder are kept.

    Run from an elevated PowerShell (Run as administrator).

.PARAMETER Source
    Repository folder to install from. Defaults to the repository containing this
    script. A WSL path such as \\wsl.localhost\Debian\home\me\net-sentry works.

.PARAMETER Ref
    Git commit, branch or tag to install when git is available (default HEAD).
    Without git, the working tree is copied instead.

.PARAMETER Port
    Web UI port (default 8100, so it does not clash with development on 8000/8001).

.PARAMETER AtLogon
    Run as the current user when they log on, instead of as SYSTEM at boot. Use this
    if a scanner needs the user's session (for example Windows nearby discovery).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File deploy\service\windows\install.ps1 -Port 8100
#>
[CmdletBinding()]
param(
    [string]$Source = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path,
    [string]$Ref = 'HEAD',
    [ValidateRange(1, 65535)][int]$Port = 8100,
    [string]$BindHost = '127.0.0.1',
    [string]$InstallDir = (Join-Path $env:ProgramData 'NetSentry'),
    [string]$TaskName = 'NetSentry',
    [switch]$AtLogon
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated PowerShell (Run as administrator).'
    }
}

function Find-Python {
    foreach ($candidate in @('py -3.13', 'py -3', 'python')) {
        $parts = $candidate.Split(' ')
        $exe = Get-Command $parts[0] -ErrorAction SilentlyContinue
        if (-not $exe) { continue }
        $arguments = @($parts | Select-Object -Skip 1) + @('-c', 'import sys; print(sys.executable); raise SystemExit(sys.version_info < (3, 13))')
        $output = & $exe.Source @arguments 2>$null
        if ($LASTEXITCODE -eq 0 -and $output) { return ($output | Select-Object -Last 1).Trim() }
    }
    throw 'Python 3.13 or newer is required. Install it from https://www.python.org/downloads/windows/ (for all users).'
}

function Test-PortInUse([int]$Number) {
    $listener = Get-NetTCPConnection -State Listen -LocalPort $Number -ErrorAction SilentlyContinue
    return [bool]$listener
}

Assert-Admin
$existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existingTask) { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue }
# Stopping the task ends cmd.exe; also stop the collector it started so files and the port are released.
Get-CimInstance Win32_Process -Filter "Name = 'net-sentry.exe' OR Name = 'python.exe'" |
    Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($InstallDir, [StringComparison]::OrdinalIgnoreCase) } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 2
if (Test-PortInUse $Port) { throw "Port $Port is already in use by another program; choose another with -Port." }

$python = Find-Python
Write-Host "Using Python: $python"
New-Item -ItemType Directory -Force -Path $InstallDir, (Join-Path $InstallDir 'data\photos'), (Join-Path $InstallDir 'releases') | Out-Null

# 1. Snapshot the source into a new release folder.
$git = Get-Command git -ErrorAction SilentlyContinue
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if ($git -and (Test-Path (Join-Path $Source '.git'))) {
    $commit = (& $git.Source -c "safe.directory=*" -C $Source rev-parse --verify "$Ref^{commit}").Trim()
    $release = Join-Path $InstallDir "releases\$stamp-$($commit.Substring(0, 12))"
    $zip = Join-Path $env:TEMP "net-sentry-$commit.zip"
    & $git.Source -c "safe.directory=*" -C $Source archive --format=zip -o $zip $commit
    if ($LASTEXITCODE -ne 0) { throw 'git archive failed.' }
    Expand-Archive -Path $zip -DestinationPath $release -Force
    Remove-Item $zip
    Set-Content -Path (Join-Path $release 'INSTALLED_COMMIT') -Value $commit
    Write-Host "Installing commit $commit"
} else {
    $release = Join-Path $InstallDir "releases\$stamp-worktree"
    Write-Host 'git not found: copying the working tree (uncommitted changes included).'
    robocopy $Source $release /E /NFL /NDL /NJH /NJS /NP /XD .git .venv .cache node_modules __pycache__ build /XF *.db *.db-journal | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Copy failed (robocopy exit code $LASTEXITCODE)." }
}

# 2. Build the environment with uv (kept in a private tools environment).
$tools = Join-Path $InstallDir 'tools'
if (-not (Test-Path (Join-Path $tools 'Scripts\uv.exe'))) {
    & $python -m venv $tools
    & (Join-Path $tools 'Scripts\python.exe') -m pip install --quiet --disable-pip-version-check uv
    if ($LASTEXITCODE -ne 0) { throw 'Installing uv failed.' }
}
$uv = Join-Path $tools 'Scripts\uv.exe'
$env:UV_CACHE_DIR = Join-Path $InstallDir 'uv-cache'
$env:UV_PROJECT_ENVIRONMENT = Join-Path $release '.venv'
& $uv sync --frozen --no-dev --no-editable --python $python --project $release --quiet
if ($LASTEXITCODE -ne 0) { throw 'Building the Python environment failed.' }
Remove-Item Env:UV_PROJECT_ENVIRONMENT

# 3. Config (kept across upgrades) and the launcher.
$config = Join-Path $InstallDir 'config.yaml'
if (-not (Test-Path $config)) {
    Copy-Item (Join-Path $release 'config.yaml.example') $config
    Write-Host "Created $config from the example; edit it to choose scanners."
}
$data = Join-Path $InstallDir 'data'
$launcher = Join-Path $InstallDir 'run-net-sentry.cmd'
$dbPath = (Join-Path $data 'net-sentry.db').Replace('\', '/')
@"
@echo off
rem Generated by install.ps1. Starts the currently installed release.
set NET_SENTRY_CONFIG=$config
set DATABASE_URL=sqlite:///$dbPath
set NET_SENTRY_API_PORT=$Port
set NET_SENTRY_API_HOST=$BindHost
set NET_SENTRY_PHOTO_DIRECTORY=$data\photos
set PYTHONUNBUFFERED=1
set PYTHONIOENCODING=utf-8
cd /d "$data"
"$release\.venv\Scripts\python.exe" -m src.service_log --continuous > "$data\launcher.log" 2>&1
"@ | Set-Content -Path $launcher -Encoding ASCII

# 4. Scheduled task: start at boot (or logon), restart on failure, no time limit.
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$launcher`"" -WorkingDirectory $data
if ($AtLogon) {
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
} else {
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
}
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description "Net Sentry collector and web UI on http://localhost:$Port/" -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

# 5. Keep the current and previous release only.
Get-ChildItem (Join-Path $InstallDir 'releases') -Directory | Sort-Object Name -Descending | Select-Object -Skip 2 |
    ForEach-Object { Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }

for ($i = 0; $i -lt 30; $i++) {
    try {
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 "http://127.0.0.1:$Port/api/v1/health" | Out-Null
        Write-Host "Net Sentry is running: http://localhost:$Port/  (log: $data\service.log)"
        exit 0
    } catch { Start-Sleep -Seconds 1 }
}
Write-Warning "The task started but the web UI did not answer on port $Port yet. Check $data\service.log"
exit 1
