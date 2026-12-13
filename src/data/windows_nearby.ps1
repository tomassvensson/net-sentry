$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$runtime = [System.Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()
$references = @(
    "$env:windir\System32\WinMetadata\Windows.Devices.winmd",
    "$env:windir\System32\WinMetadata\Windows.Foundation.winmd",
    (Join-Path $runtime 'System.Runtime.dll'),
    (Join-Path $runtime 'System.Runtime.WindowsRuntime.dll'),
    (Join-Path $runtime 'System.Runtime.InteropServices.WindowsRuntime.dll')
)
$parameters = New-Object System.CodeDom.Compiler.CompilerParameters
$parameters.CompilerOptions = (($references | ForEach-Object { '/reference:"' + $_ + '"' }) -join ' ')
Add-Type -CompilerParameters $parameters -TypeDefinition (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'windows_nearby.cs') -Raw)
[NetSentryNearby]::Discover() | ConvertTo-Json -Depth 6 -Compress
