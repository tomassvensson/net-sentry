param([switch]$Continuous, [int]$ParentId, [switch]$ClassicBluetooth, [switch]$ExitOnStdinClose)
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
