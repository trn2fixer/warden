# Quick look at the Add dialog with Advanced expanded. Reuses the vault from ui-full.ps1.
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, Microsoft.VisualBasic
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class Fg2 {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  public static uint Pid() { uint pid; GetWindowThreadProcessId(GetForegroundWindow(), out pid); return pid; }
  public static int[] Rect(IntPtr h) { RECT r; GetWindowRect(h, out r); return new int[] { r.Left, r.Top, r.Right, r.Bottom }; }
}
"@
[Fg2]::SetProcessDPIAware() | Out-Null
$root = Split-Path $PSScriptRoot -Parent
$dir = Join-Path $env:TEMP "warden-full"
$vault = Join-Path $dir "vault.wrdn"
$exe = Join-Path $root "src\Warden.App\bin\Debug\net8.0-windows\Warden.exe"
$p = Start-Process -FilePath $exe -ArgumentList "--allow-capture --vault `"$vault`"" -PassThru
Start-Sleep -Seconds 3
function Keys($k) { if ([Fg2]::Pid() -ne $p.Id) { [Microsoft.VisualBasic.Interaction]::AppActivate($p.Id); Start-Sleep -Milliseconds 400 }; if ([Fg2]::Pid() -ne $p.Id) { Write-Output "ABORT focus"; Stop-Process -Id $p.Id -Force; exit 99 }; [System.Windows.Forms.SendKeys]::SendWait($k) }
function Shot($name) {
    $p.Refresh(); $m = [Fg2]::Rect($p.MainWindowHandle); $f = [Fg2]::Rect([Fg2]::GetForegroundWindow())
    $l = [Math]::Min($m[0], $f[0]); $t = [Math]::Min($m[1], $f[1]); $r = [Math]::Max($m[2], $f[2]); $b = [Math]::Max($m[3], $f[3])
    $bmp = New-Object System.Drawing.Bitmap ($r - $l), ($b - $t); $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($l, $t, 0, 0, (New-Object System.Drawing.Size ($r - $l), ($b - $t)))
    $bmp.Save((Join-Path $dir "$name.png"), [System.Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()
}
Keys "full-walkthrough-passphrase"; Keys "{ENTER}"; Start-Sleep -Seconds 4
Keys "^,"; Start-Sleep -Seconds 1
Shot "settings-top"
Keys "{ESC}"; Start-Sleep -Milliseconds 300
Keys "^n"; Start-Sleep -Milliseconds 800
Keys "{TAB}{TAB}{TAB}{TAB}{TAB} "   # tab to the Advanced toggle and press space
Start-Sleep -Milliseconds 600
Shot "dlg-advanced"
Keys "{ESC}"; Start-Sleep -Milliseconds 300
Stop-Process -Id $p.Id -Force
