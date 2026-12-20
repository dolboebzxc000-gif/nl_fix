$ErrorActionPreference='Continue'
$tmp = Join-Path $env:TEMP 'nl_map_test'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
Remove-Item (Join-Path $tmp 'mapme.log') -ErrorAction SilentlyContinue
Remove-Item (Join-Path $tmp 'host.log') -ErrorAction SilentlyContinue
$p = Start-Process -FilePath (Resolve-Path 'nl_fix\test\host.exe') -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 400
& python 'nl_fix\nl_map.py' --pid $p.Id --dll 'nl_fix\test\mapme.dll' --wait-ms 10000
Start-Sleep -Milliseconds 700
$exited = $p.HasExited
"alive=$(-not $exited)"
if ($exited) { "exitcode=0x{0:X8}" -f $p.ExitCode }
$f = Join-Path $tmp 'mapme.log'
if (Test-Path $f) { "mapme.log size=$((Get-Item $f).Length)"; Get-Content $f }
$h = Join-Path $tmp 'host.log'
if (Test-Path $h) { "host.log:"; Get-Content $h } else { "(no host.log)" }
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
