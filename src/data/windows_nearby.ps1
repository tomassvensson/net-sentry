# Run by hand to see everything Windows reports for 45 seconds:
#   powershell -ExecutionPolicy Bypass -File windows_nearby.ps1 -Diagnose -ClassicBluetooth
param(
    [switch]$Continuous, [int]$ParentId, [switch]$ClassicBluetooth,
    [switch]$Diagnose, [ValidateRange(5, 120)][int]$Seconds = 45, [switch]$ExitOnStdinClose
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$runtime = [System.Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()
$references = @(
    "$env:windir\System32\WinMetadata\Windows.Devices.winmd",
    "$env:windir\System32\WinMetadata\Windows.Foundation.winmd",
    (Join-Path $runtime 'System.dll'),
    (Join-Path $runtime 'System.Runtime.dll'),
    (Join-Path $runtime 'System.Runtime.WindowsRuntime.dll'),
    (Join-Path $runtime 'System.Runtime.InteropServices.WindowsRuntime.dll')
)
$parameters = New-Object System.CodeDom.Compiler.CompilerParameters
$parameters.CompilerOptions = (($references | ForEach-Object { '/reference:"' + $_ + '"' }) -join ' ')
Add-Type -CompilerParameters $parameters -TypeDefinition (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'windows_nearby.cs') -Raw)
if ($Continuous -and $ParentId) { [NetSentryNearby]::ExitWhenParentStops($ParentId) }
if ($ExitOnStdinClose) { [NetSentryNearby]::ExitWhenInputCloses() }
if ($Diagnose) {
    $watcher = [NetSentryNearby]::new($ClassicBluetooth.IsPresent, $true)
    try { $report = $watcher.Snapshot($Seconds) } finally { $watcher.Dispose() }
    try {
        $report['adapters'] = @(Get-NetAdapter -Physical |
            Where-Object { "$($_.PhysicalMediaType)" -like '*802.11*' } |
            ForEach-Object { @{ name = $_.Name; description = $_.InterfaceDescription; status = "$($_.Status)" } })
    } catch { $report['errors'].Add('Could not list the Wi-Fi adapters') }
    $report['services'] = @(Get-Service WlanSvc, WFDSConMgrSvc, DeviceAssociationService, wcncsvc, bthserv -ErrorAction SilentlyContinue |
        ForEach-Object { @{ name = $_.Name; status = "$($_.Status)" } })
    try { $report['radios'] = [NetSentryNearby]::Radios() } catch { $report['errors'].Add('Could not read the radio switches') }
    try { $report['networks'] = [NetSentryNearby]::Networks() }
    catch { $report['errors'].Add('Could not scan for Wi-Fi networks (is location access allowed?)') }
    # Says per adapter whether its driver supports Wi-Fi Direct. The text follows the Windows language.
    $report['drivers'] = @(netsh wlan show wirelesscapabilities | Where-Object { $_ -match 'P2P|Wi-Fi Direct|Interface name|Schnittstellenname|Nom de' } |
        ForEach-Object { "$_".Trim() })
    $report['windows'] = "$([Environment]::OSVersion.Version)"
    [Console]::WriteLine(($report | ConvertTo-Json -Depth 6))
    return
}
$watcher = [NetSentryNearby]::new($ClassicBluetooth.IsPresent)
try {
    do {
        $snapshot = $watcher.NextSnapshot() | ConvertTo-Json -Depth 6 -Compress
        [Console]::WriteLine($snapshot)
        [Console]::Out.Flush()
    } while ($Continuous)
} finally {
    $watcher.Dispose()
}
