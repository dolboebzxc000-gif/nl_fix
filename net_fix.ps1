param(
    [ValidateSet('status','wifi','revert-wifi','steam-limit','steam-unlimited')]
    [string]$Action = 'status',
    [double]$Mbps = 60,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
$TAB = [string][char]9

function Get-WifiAdapter {
    Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and ($_.InterfaceDescription -match 'Wi-Fi|Wireless|MT79|802\.11') } | Select-Object -First 1
}

function Get-PnpKey {
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
    Get-ChildItem $base -ErrorAction SilentlyContinue | ForEach-Object {
        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        if ($p.DriverDesc -match 'MT7921|MT79|MediaTek Wi-Fi') { $_ }
    } | Select-Object -First 1
}

function Show-Status {
    $a = Get-WifiAdapter
    if ($a) {
        "adapter : $($a.Name) | $($a.InterfaceDescription)"
        "link    : $($a.LinkSpeed)"
    }
    $k = Get-PnpKey
    if ($k) {
        $v = (Get-ItemProperty $k.PSPath -Name PnPCapabilities -ErrorAction SilentlyContinue).PnPCapabilities
        "pnp caps: $v (24 = power saving off)"
    }
    if ($a) {
        $r = Get-NetAdapterAdvancedProperty -Name $a.Name -RegistryKeyword RoamIndicateTh -ErrorAction SilentlyContinue
        if ($r) { "roaming : $($r.RegistryValue) / $($r.DisplayValue)" }
    }
    $steam = (Get-ItemProperty 'HKCU:\Software\Valve\Steam' -ErrorAction SilentlyContinue).SteamPath
    if ($steam) {
        $log = Join-Path $steam 'logs\content_log.txt'
        if (Test-Path $log) {
            "steam   :"
            Get-Content $log -Tail 4 | Where-Object { $_ -match 'download rate' } | ForEach-Object { "  $_" }
        }
        $cfg = Join-Path $steam 'config\config.vdf'
        if (Test-Path $cfg) {
            $hit = Select-String -Path $cfg -Pattern 'DownloadThrottleKbps' -ErrorAction SilentlyContinue
            if ($hit) { "throttle: $($hit.Line.Trim())" } else { "throttle: not set (unlimited)" }
        }
        "steam running: $([bool](Get-Process steam -ErrorAction SilentlyContinue))"
    }
    "ping 8.8.8.8 x10:"
    $p = Test-Connection -ComputerName 8.8.8.8 -Count 10 -ErrorAction SilentlyContinue
    if ($p) {
        $loss = 10 - $p.Count
        $avg = [math]::Round(($p | Measure-Object ResponseTime -Average).Average, 1)
        $max = ($p | Measure-Object ResponseTime -Maximum).Maximum
        "  loss $loss/10, avg $avg ms, max $max ms"
    }
}

function Enable-WifiTweaks {
    $a = Get-WifiAdapter
    if (-not $a) { throw 'wifi adapter not found' }
    $k = Get-PnpKey
    if ($k) {
        Set-ItemProperty -Path $k.PSPath -Name PnPCapabilities -Value 24 -Type DWord
        "pnp caps -> 24"
    }
    try {
        Set-NetAdapterAdvancedProperty -Name $a.Name -RegistryKeyword RoamIndicateTh -RegistryValue 2 -NoRestart -ErrorAction Stop
        "roaming -> 2"
    } catch { "roaming set failed: $($_.Exception.Message)" }
    & powercfg /setacvalueindex SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 0 | Out-Null
    & powercfg /setdcvalueindex SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 0 | Out-Null
    & powercfg /setactive SCHEME_CURRENT | Out-Null
    "wireless power plan -> max performance"
}

function Revert-WifiTweaks {
    $k = Get-PnpKey
    if ($k) {
        Remove-ItemProperty -Path $k.PSPath -Name PnPCapabilities -ErrorAction SilentlyContinue
        "pnp caps removed"
    }
    $a = Get-WifiAdapter
    if ($a) {
        try {
            Set-NetAdapterAdvancedProperty -Name $a.Name -RegistryKeyword RoamIndicateTh -RegistryValue 5 -NoRestart -ErrorAction Stop
            "roaming -> 5 (default)"
        } catch { "roaming revert failed: $($_.Exception.Message)" }
    }
}

function Set-SteamThrottle([int]$Kbps) {
    $steam = (Get-ItemProperty 'HKCU:\Software\Valve\Steam' -ErrorAction SilentlyContinue).SteamPath
    if (-not $steam) { throw 'steam path not found in registry' }
    $exe = Join-Path $steam 'steam.exe'
    $cfg = Join-Path $steam 'config\config.vdf'
    if (-not (Test-Path $cfg)) { throw "no config.vdf at $cfg" }

    if (Get-Process steam -ErrorAction SilentlyContinue) {
        if ($DryRun) { "steam is running -- dry run, would shut it down" }
        else {
            "closing steam..."
            & $exe -shutdown | Out-Null
            for ($i = 0; $i -lt 60; $i++) {
                if (-not (Get-Process steam -ErrorAction SilentlyContinue)) { break }
                Start-Sleep -Milliseconds 500
            }
            if (Get-Process steam -ErrorAction SilentlyContinue) { throw 'steam did not exit in 30 s' }
        }
    }

    $lines = [System.Collections.Generic.List[string]](Get-Content $cfg)
    $start = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*"Steam"\s*$') { $start = $i; break }
    }
    if ($start -lt 0) { throw 'no "Steam" block in config.vdf' }
    $open = -1
    for ($i = $start + 1; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*\{\s*$') { $open = $i; break }
    }
    if ($open -lt 0) { throw 'no opening brace after "Steam"' }

    $depth = 0; $close = -1
    for ($i = $open; $i -lt $lines.Count; $i++) {
        $depth += ([regex]::Matches($lines[$i], '\{')).Count
        $depth -= ([regex]::Matches($lines[$i], '\}')).Count
        if ($depth -eq 0) { $close = $i; break }
    }
    if ($close -lt 0) { throw 'unbalanced Steam block' }

    $newline = $TAB + $TAB + $TAB + $TAB + '"DownloadThrottleKbps"' + $TAB + $TAB + '"' + $Kbps + '"'
    $done = $false
    for ($i = $open + 1; $i -lt $close; $i++) {
        if ($lines[$i] -match '^\s*"DownloadThrottleKbps"\s') {
            $lines[$i] = $newline
            $done = $true
            break
        }
    }
    if (-not $done) { $lines.Insert($open + 1, $newline) }

    if ($DryRun) {
        "dry run: would set DownloadThrottleKbps = $Kbps"
        $lines[($open)..([Math]::Min($open + 2, $lines.Count - 1))] | ForEach-Object { "  $_" }
        return
    }

    $backup = "$cfg.bak_" + (Get-Date -Format 'yyyyMMdd-HHmmss')
    Copy-Item $cfg $backup
    "backup -> $backup"
    [System.IO.File]::WriteAllLines($cfg, $lines, (New-Object System.Text.UTF8Encoding($false)))
    "config.vdf -> DownloadThrottleKbps $Kbps"

    Start-Process -FilePath $exe -WorkingDirectory $steam
    "steam started"
}

switch ($Action) {
    'status' { Show-Status }
    'wifi' { Enable-WifiTweaks; Show-Status }
    'revert-wifi' { Revert-WifiTweaks }
    'steam-limit' {
        $kbps = [int][math]::Round($Mbps * 1024 / 8)
        Set-SteamThrottle $kbps
    }
    'steam-unlimited' { Set-SteamThrottle 0 }
}
