$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$sdk  = 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64'
$cl   = 'C:\Program Files\LLVM\bin\clang-cl.exe'
$ld   = 'C:\Program Files\LLVM\bin\lld-link.exe'

function Step($desc, [scriptblock]$sb) {
    & $sb
    if ($LASTEXITCODE -ne 0) { throw "$desc failed ($LASTEXITCODE)" }
}

Step 'compile mapme' { & $cl /nologo /c /O2 /GS- /guard:cf- /D_AMD64_ /Fo"$root\mapme.obj" "$root\mapme.c" }
Step 'link mapme'    { & $ld /nologo /dll /entry:DllMain /nodefaultlib /machine:x64 /out:"$root\mapme.dll" "$root\mapme.obj" "$sdk\kernel32.lib" }
Step 'compile host'  { & $cl /nologo /c /O2 /GS- /guard:cf- /D_AMD64_ /Fo"$root\host.obj" "$root\host.c" }
Step 'link host'     { & $ld /nologo /entry:entry /nodefaultlib /machine:x64 /subsystem:console /out:"$root\host.exe" "$root\host.obj" "$sdk\kernel32.lib" }
Step 'compile host2' { & $cl /nologo /c /O2 /GS- /guard:cf- /D_AMD64_ /Fo"$root\host2.obj" "$root\host2.c" }
Step 'link host2'    { & $ld /nologo /entry:entry /nodefaultlib /machine:x64 /subsystem:console /out:"$root\host2.exe" "$root\host2.obj" "$sdk\kernel32.lib" }
Get-Item "$root\mapme.dll","$root\host.exe","$root\host2.exe" | Select-Object Name,Length
