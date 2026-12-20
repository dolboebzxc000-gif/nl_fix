$ErrorActionPreference='Continue'
Get-Process host,host2 -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 300
$tmp = Join-Path $env:TEMP 'nl_map_test'
Remove-Item (Join-Path $tmp 'mapme.log') -ErrorAction SilentlyContinue
Remove-Item (Join-Path $tmp 'host.log') -ErrorAction SilentlyContinue
$p = Start-Process -FilePath (Resolve-Path 'nl_fix\test\host.exe') -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 500
& python 'nl_fix\nl_map.py' --pid $p.Id --dll 'nl_fix\test\mapme.dll' --wait-ms 6000 2>&1 | Select-Object -First 14
Start-Sleep -Milliseconds 400
"alive=$(-not $p.HasExited)"
$h = Join-Path $tmp 'host.log'
if (Test-Path $h) { '--- host.log'; Get-Content $h }
$f = Join-Path $tmp 'mapme.log'
if (Test-Path $f) { '--- mapme.log'; Get-Content $f }
Get-Process host,host2 -ErrorAction SilentlyContinue | Stop-Process -Force
