$ErrorActionPreference='Continue'
$root = 'nl_fix\test'
$tmp = Join-Path $env:TEMP 'nl_map_test'
Get-Process host,host2 -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 400
python "$root\patch_tls.py" "$root\mapme.dll" | Out-File -Encoding ascii "$root\patch.out"
Remove-Item (Join-Path $tmp 'mapme.log') -ErrorAction SilentlyContinue
Remove-Item (Join-Path $tmp 'host.log') -ErrorAction SilentlyContinue
$p = Start-Process -FilePath (Resolve-Path "$root\host.exe") -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 400
& python 'nl_fix\nl_map.py' --pid $p.Id --dll "$root\mapme.dll" --wait-ms 4000 *> "$root\map.out"
Start-Sleep -Milliseconds 600
"alive=$(-not $p.HasExited)"
if ($p.HasExited) { "exitcode=0x{0:X8}" -f $p.ExitCode }
Get-Process host,host2 -ErrorAction SilentlyContinue | Stop-Process -Force
"done"
