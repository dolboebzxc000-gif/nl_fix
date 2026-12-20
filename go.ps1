param(
    [string]$Dll = "$env:USERPROFILE\Downloads\_nl_crack_tg\neverlose by @televensi.dll",
    [int]$WaitSec = 600,
    [int]$WaitModuleSec = 300,
    [int]$VerifySec = 15,
    [switch]$Launch
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$log  = Join-Path $root 'last_run.log'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'run as administrator' }
if (-not (Test-Path $Dll)) { throw "no dll: $Dll" }

if ($Launch -and -not (Get-Process cs2 -ErrorAction SilentlyContinue)) {
    "launching cs2 through steam..."
    Start-Process 'steam://rungameid/730'
}

"waiting for cs2.exe (up to $WaitSec s)..."
$deadline = (Get-Date).AddSeconds($WaitSec)
while (-not (Get-Process cs2 -ErrorAction SilentlyContinue)) {
    if ((Get-Date) -gt $deadline) { throw 'cs2.exe did not appear in time' }
    Start-Sleep -Seconds 1
}
$p = Get-Process cs2 | Select-Object -First 1
"cs2.exe pid=$($p.Id), waiting for client.dll to load..."

$mapArgs = @(
    (Join-Path $root 'nl_map.py'),
    '--process', 'cs2.exe',
    '--dll', $Dll,
    '--wait-module', 'client.dll',
    '--wait-module-seconds', "$WaitModuleSec",
    '--wait-ms', '8000',
    '--verify-seconds', "$VerifySec"
)
& python @mapArgs 2>&1 | Tee-Object -FilePath $log

"exit=$LASTEXITCODE"
"log: $log"
