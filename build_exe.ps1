param(
    [string]$Dll = "$env:USERPROFILE\Downloads\_nl_crack_tg\neverlose by @televensi.dll"
)
$ErrorActionPreference = 'Stop'
$dllPath = (Resolve-Path $Dll).Path
$injector = Join-Path $PSScriptRoot 'nl_injector.py'
$configs = Join-Path $PSScriptRoot 'configs'

python -m PyInstaller --noconfirm --clean --onefile --console --uac-admin --name nl_injector --paths $PSScriptRoot --add-data "$dllPath;payload" --add-data "$configs;payload/configs" --distpath (Join-Path $PSScriptRoot 'dist') --workpath (Join-Path $PSScriptRoot 'build\work') --specpath (Join-Path $PSScriptRoot 'build') $injector

"exe: $(Join-Path $PSScriptRoot 'dist\nl_injector.exe')"
