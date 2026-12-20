param([switch]$Quiet)
$ErrorActionPreference = 'SilentlyContinue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$ok = 0; $wait = 0

function Line([string]$tag, [string]$text, [bool]$pass) {
    if ($pass) { $script:ok++ } else { $script:wait++ }
    $mark = if ($pass) { '[OK]  ' } else { '[WAIT]' }
    "$mark $tag : $text"
}

$exe = Join-Path $root 'dist\nl_injector.exe'
$lua = Join-Path $root 'dist\lua'

Line 'injector' $(if (Test-Path $exe) { "$([math]::Round((Get-Item $exe).Length/1MB,1)) MB" } else { 'MISSING' }) (Test-Path $exe)
Line 'lua dir'  $(if (Test-Path $lua) { "$((Get-ChildItem $lua -Recurse -File | Measure-Object).Count) files" } else { 'MISSING' }) (Test-Path $lua)

$steam = (Get-ItemProperty 'HKCU:\Software\Valve\Steam').SteamPath
$game = Join-Path $steam 'steamapps\common\Counter-Strike Global Offensive'
$exe2 = Join-Path $game 'game\bin\win64\cs2.exe'
$cd = Join-Path $game 'game\csgo\bin\win64\client.dll'
Line 'cs2.exe'    $(if (Test-Path $exe2) { 'present' } else { 'not installed yet' }) (Test-Path $exe2)
Line 'client.dll' $(if (Test-Path $cd) { "$([math]::Round((Get-Item $cd).Length/1MB,1)) MB" } else { 'not installed yet' }) (Test-Path $cd)

$acf = Join-Path $steam 'steamapps\appmanifest_730.acf'
if (Test-Path $acf) {
    $t = Get-Content $acf -Raw
    $dl = [double]([regex]::Match($t, '"BytesDownloaded"\s+"(\d+)"').Groups[1].Value)
    $to = [double]([regex]::Match($t, '"BytesToDownload"\s+"(\d+)"').Groups[1].Value)
    $state = [regex]::Match($t, '"StateFlags"\s+"(\d+)"').Groups[1].Value
    $done = ($to -gt 0) -and ($dl -ge $to) -and ($state -eq '4')
    $pct = if ($to -gt 0) { [math]::Round(100*$dl/$to,1) } else { 0 }
    $left = [math]::Round(($to-$dl)/1GB,2)
    Line 'download' "$pct pct left $left GB state $state" $done
}

$lc = Join-Path $steam 'userdata\819037327\config\localconfig.vdf'
$lo = if (Test-Path $lc) { (Select-String -Path $lc -Pattern 'LaunchOptions').Line.Trim() } else { '' }
Line 'launch opts' $(if ($lo) { $lo } else { 'not found' }) ($lo -match 'insecure')

$disk = Get-PSDrive C
$freeGB = [math]::Round($disk.Free/1GB,1)
Line 'disk C:' "$freeGB GB free" ($freeGB -gt 8)

""
if ($wait -eq 0) { 'READY' } else { "WAITING for $wait item(s)" }
exit 0
