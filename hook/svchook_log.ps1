param(
    [Parameter(Mandatory = $true)][string]$Serial,
    [string]$Adb = 'adb',
    [string]$Source = 'logcat',
    [string]$DeviceFile = '/data/local/tmp/svc/svc.txt'
)

# ASCII-only script (no BOM required for Windows PowerShell 5.1).
# Streams SvcHook logcat to this console window only; it does not write any file.
$ErrorActionPreference = 'Continue'
$utf8 = New-Object System.Text.UTF8Encoding($false)
try { & "$env:SystemRoot\System32\chcp.com" 65001 | Out-Null } catch { }
try { [Console]::OutputEncoding = $utf8 } catch { }
try { $Host.UI.RawUI.WindowTitle = 'SvcHook Live Log' } catch { }

if ($Source -eq 'file') {
    # File mode: follow the on-device svc.txt as new lines are appended.
    & $Adb -s $Serial shell "tail -n +1 -f $DeviceFile"
} else {
    & $Adb -s $Serial logcat -v time -s 'SvcHook:*'
}
