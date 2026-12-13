<#
.SYNOPSIS
    Remove the Net Sentry scheduled task. Config and data are kept unless -Purge is given.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramData 'NetSentry'),
    [string]$TaskName = 'NetSentry',
    [switch]$Purge
)
$ErrorActionPreference = 'Stop'
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}
# Stop a still-running collector started by the task.
Get-CimInstance Win32_Process -Filter "Name = 'net-sentry.exe' OR Name = 'python.exe'" |
    Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($InstallDir, [StringComparison]::OrdinalIgnoreCase) } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
if ($Purge) {
    Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host 'Removed task, program, config and data.'
} else {
    foreach ($folder in 'releases', 'tools', 'uv-cache') {
        Remove-Item (Join-Path $InstallDir $folder) -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-Item (Join-Path $InstallDir 'run-net-sentry.cmd') -ErrorAction SilentlyContinue
    Write-Host "Removed task and program. Kept $InstallDir\config.yaml and $InstallDir\data (use -Purge to delete)."
}
