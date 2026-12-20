$ErrorActionPreference='Stop'
$key='HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\host.exe'
New-Item -Path $key -Force | Out-Null
New-ItemProperty -Path $key -Name DumpFolder -Value (Join-Path $env:TEMP 'nl_map_test\dumps') -PropertyType ExpandString -Force | Out-Null
New-ItemProperty -Path $key -Name DumpType -Value 2 -PropertyType DWord -Force | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $env:TEMP 'nl_map_test\dumps') | Out-Null
Get-ChildItem (Join-Path $env:TEMP 'nl_map_test\dumps') -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
$tmp = Join-Path $env:TEMP 'nl_map_test'
Remove-Item (Join-Path $tmp 'mapme.log') -ErrorAction SilentlyContinue
$p = Start-Process -FilePath (Resolve-Path 'nl_fix\test\host.exe') -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 400
& python 'nl_fix\nl_map.py' --pid $p.Id --dll 'nl_fix\test\mapme.dll' --wait-ms 10000
"alive=$(-not $p.HasExited)"
Start-Sleep -Seconds 3
Get-ChildItem (Join-Path $env:TEMP 'nl_map_test\dumps') | Select-Object Name,Length | Format-Table | Out-String
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
