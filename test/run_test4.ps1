$ErrorActionPreference='Continue'
Get-Process host,host2 -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 400
$tmp = Join-Path $env:TEMP 'nl_map_test'
Remove-Item (Join-Path $tmp 'mapme.log') -ErrorAction SilentlyContinue
Remove-Item (Join-Path $tmp 'host.log') -ErrorAction SilentlyContinue
Remove-Item 'nl_fix\test\host.exe','nl_fix\test\mapme.dll' -ErrorAction SilentlyContinue
powershell -NoProfile -ExecutionPolicy Bypass -File 'nl_fix\test\build.ps1' 2>&1 | Out-Null
python 'nl_fix\test\patch_tls.py' 'nl_fix\test\mapme.dll' | Out-Null
$p = Start-Process -FilePath (Resolve-Path 'nl_fix\test\host.exe') -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 400
& python 'nl_fix\nl_map.py' --pid $p.Id --dll 'nl_fix\test\mapme.dll' --wait-ms 4000 2>&1 | Select-Object -Last 6
Start-Sleep -Milliseconds 500
"alive=$(-not $p.HasExited)"
if ($p.HasExited) { "exitcode=0x{0:X8}" -f $p.ExitCode }
$f = Join-Path $tmp 'mapme.log'
if (Test-Path $f) { '--- mapme.log'; Get-Content $f -TotalCount 12 }
$h = Join-Path $tmp 'host.log'
if (Test-Path $h) { '--- host.log'; Get-Content $h -TotalCount 4 }
Get-Process host,host2 -ErrorAction SilentlyContinue | Stop-Process -Force
