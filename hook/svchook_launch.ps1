param(
    [Parameter(Mandatory = $true)][string]$Serial,
    [Parameter(Mandatory = $true)][string]$Adb,
    [Parameter(Mandatory = $true)][string]$Logger,
    [Parameter(Mandatory = $true)][string]$PowerShell,
    [string]$Source = 'logcat',
    [string]$DeviceFile = '/data/local/tmp/svc/svc.txt'
)

# Starts the live logger in its own console window and returns immediately.
# ASCII-only script (no BOM required for Windows PowerShell 5.1).
$argList = @(
    '-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass',
    '-File', $Logger,
    '-Serial', $Serial,
    '-Adb', $Adb,
    '-Source', $Source,
    '-DeviceFile', $DeviceFile
)
Start-Process -FilePath $PowerShell -ArgumentList $argList | Out-Null
