$ErrorActionPreference='Stop'
$test = 'nl_fix\test'
$tmp = Join-Path $env:TEMP 'nl_map_test'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
Remove-Item (Join-Path $tmp 'mapme.log') -ErrorAction SilentlyContinue
$p = Start-Process -FilePath (Resolve-Path "$test\host.exe") -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 500
"host pid $($p.Id) alive $(-not $p.HasExited)"
& python 'nl_fix\nl_map.py' --pid $p.Id --dll "$test\mapme.dll" --dry-run
"--- log after dry run ---"
if (Test-Path (Join-Path $tmp 'mapme.log')) { Get-Content (Join-Path $tmp 'mapme.log') } else { '(no log)' }
& python 'nl_fix\nl_map.py' --pid $p.Id --dll "$test\mapme.dll" --wait-ms 20000
"--- log after real map ---"
Get-Content (Join-Path $tmp 'mapme.log')
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
