# Pairing walkthrough: this PC (seeded vault, already syncing) approves a "new PC" played by tools/PairProbe.
#   powershell -File tools/ui-pair.ps1 -SyncUrl http://localhost:8787
param([string]$SyncUrl = "http://localhost:8787")
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, Microsoft.VisualBasic
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class Fg3 {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  public static uint Pid() { uint pid; GetWindowThreadProcessId(GetForegroundWindow(), out pid); return pid; }
  public static int[] Rect(IntPtr h) { RECT r; GetWindowRect(h, out r); return new int[] { r.Left, r.Top, r.Right, r.Bottom }; }
}
"@
[Fg3]::SetProcessDPIAware() | Out-Null
$root = Split-Path $PSScriptRoot -Parent
$dir = Join-Path $env:TEMP "warden-pair"
Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$vault = Join-Path $dir "vault.wrdn"
$pass = "pair-walkthrough-passphrase"
$script:fails = 0
function Check($ok, $what) { if ($ok) { Write-Output "PASS  $what" } else { Write-Output "FAIL  $what"; $script:fails++ } }

dotnet run --project (Join-Path $root "tools\SeedVault") -c Debug -- $vault $pass $SyncUrl | Out-Host

$exe = Join-Path $root "src\Warden.App\bin\Debug\net8.0-windows\Warden.exe"
$p = Start-Process -FilePath $exe -ArgumentList "--allow-capture --vault `"$vault`"" -PassThru
Start-Sleep -Seconds 3
function Keys($k) {
    if ([Fg3]::Pid() -ne $p.Id) { [Microsoft.VisualBasic.Interaction]::AppActivate($p.Id); Start-Sleep -Milliseconds 400 }
    if ([Fg3]::Pid() -ne $p.Id) { Write-Output "ABORT  another app took the foreground"; Stop-Process -Id $p.Id -Force; exit 99 }
    [System.Windows.Forms.SendKeys]::SendWait($k)
}
function Shot($name) {
    $p.Refresh(); $m = [Fg3]::Rect($p.MainWindowHandle); $f = if ([Fg3]::Pid() -eq $p.Id) { [Fg3]::Rect([Fg3]::GetForegroundWindow()) } else { $m }
    $l = [Math]::Min($m[0], $f[0]); $t = [Math]::Min($m[1], $f[1]); $r = [Math]::Max($m[2], $f[2]); $b = [Math]::Max($m[3], $f[3])
    $bmp = New-Object System.Drawing.Bitmap ($r - $l), ($b - $t); $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($l, $t, 0, 0, (New-Object System.Drawing.Size ($r - $l), ($b - $t)))
    $bmp.Save((Join-Path $dir "$name.png"), [System.Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()
}

Keys $pass; Keys "{ENTER}"; Start-Sleep -Seconds 5
Shot "p1-main-synced"

# The "new PC": start the probe, grab its code.
$probeOut = Join-Path $dir "probe.txt"
$probe = Start-Process -FilePath "dotnet" -ArgumentList "run --project `"$(Join-Path $root 'tools\PairProbe')`" -c Debug -- $SyncUrl New-Laptop" -RedirectStandardOutput $probeOut -PassThru -WindowStyle Hidden
$code = $null
for ($i = 0; $i -lt 40 -and -not $code; $i++) { Start-Sleep -Seconds 1; $line = Get-Content $probeOut -ErrorAction SilentlyContinue | Where-Object { $_ -like "CODE *" } | Select-Object -First 1; if ($line) { $code = $line.Substring(5).Trim() } }
Check ($null -ne $code) "probe produced a pairing code ($code)"

# Approve from this PC: Ctrl+P, type the code, Enter (look up), screenshot SAS, Enter (approve).
Keys "^p"; Start-Sleep -Seconds 1
Shot "p2-approve-dialog"
Keys $code; Start-Sleep -Milliseconds 300
Keys "{ENTER}"; Start-Sleep -Seconds 2
Shot "p3-sas"
Keys "{ENTER}"; Start-Sleep -Seconds 3
Shot "p4-approved"

$probe.WaitForExit(30000) | Out-Null
$out = Get-Content $probeOut -Raw
Write-Output "---- probe output ----"; Write-Output $out
Check ($out -match "RESULT Pulled entries=4") "new PC accepted and pulled all 4 accounts"
$sas = ([regex]::Match($out, "SAS (\d{3} \d{3})")).Groups[1].Value
Write-Output "SAS the new PC computed: $sas   (compare with p3-sas.png)"

# Settings shows two trusted PCs.
Keys "^,"; Start-Sleep -Seconds 3
Shot "p5-settings-devices"
Keys "{ESC}"; Start-Sleep -Milliseconds 500
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
Write-Output ""; Write-Output "Failures: $script:fails   (screenshots: $dir)"
exit $script:fails
