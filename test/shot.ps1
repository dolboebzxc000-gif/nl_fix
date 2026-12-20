Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  public struct RECT { public int L, T, R, B; }
}
"@
$h = [IntPtr]0x140698
[W]::ShowWindow($h, 9) | Out-Null
[W]::SetForegroundWindow($h) | Out-Null
Start-Sleep -Milliseconds 400
[W]::keybd_event(0x2D, 0, 0, [UIntPtr]::Zero)
Start-Sleep -Milliseconds 60
[W]::keybd_event(0x2D, 0, 2, [UIntPtr]::Zero)
Start-Sleep -Milliseconds 1200
$r = New-Object W+RECT
[W]::GetWindowRect($h, [ref]$r) | Out-Null
"rect: $($r.L),$($r.T) - $($r.R),$($r.B)"
$w = $r.R - $r.L; $h2 = $r.B - $r.T
if ($w -le 0 -or $h2 -le 0) { "bad rect"; exit 1 }
$bmp = New-Object System.Drawing.Bitmap $w, $h2
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($r.L, $r.T, 0, 0, $bmp.Size)
$out = "$env:TEMP\vespa_menu.png"
$bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
"saved: $out ($w x $h2)"