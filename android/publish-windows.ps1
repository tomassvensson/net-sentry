# Run in an elevated PowerShell after updating the signed android/NetSentry.apk.
[CmdletBinding()]
param([string]$InstallDir = (Join-Path $env:ProgramData 'NetSentry'))
$ErrorActionPreference = 'Stop'
$folder = Join-Path $InstallDir 'data\android'
$source = Join-Path $PSScriptRoot 'NetSentry.apk'
$target = Join-Path $folder 'NetSentry.apk'
New-Item -ItemType Directory -Path $folder -Force | Out-Null
$temp = Join-Path $folder ([guid]::NewGuid().ToString() + '.tmp')
try {
    Copy-Item -LiteralPath $source -Destination $temp
    if ((Get-FileHash $source).Hash -ne (Get-FileHash $temp).Hash) { throw 'APK copy failed verification.' }
    if (Test-Path -LiteralPath $target) {
        [System.IO.File]::Replace($temp, $target, (Join-Path $folder 'previous.apk'))
    } else {
        Move-Item -LiteralPath $temp -Destination $target
    }
    Get-FileHash $target
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp }
}
