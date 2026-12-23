# Full UI walk-through with assertions. Drives the real app with keystrokes against a throwaway vault.
#   powershell -File tools/ui-full.ps1 [-SyncUrl http://localhost:8787]
# Screenshots land in %TEMP%\warden-full. Exit code = number of failed checks.
param([string]$SyncUrl = "")
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, Microsoft.VisualBasic

$root  = Split-Path $PSScriptRoot -Parent
$dir   = Join-Path $env:TEMP "warden-full"
$vault = Join-Path $dir "vault.wrdn"
$pass  = "full-walkthrough-passphrase"
$exe   = Join-Path $root "src\Warden.App\bin\Debug\net8.0-windows\Warden.exe"
$qrExe = Join-Path $root "tools\QrShow\bin\Debug\net8.0-windows\QrShow.exe"
Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $dir | Out-Null

$script:fails = 0
function Check($ok, $what) { if ($ok) { Write-Output "PASS  $what" } else { Write-Output "FAIL  $what"; $script:fails++ } }

# Keystrokes go to whichever window is in front. Refuse to type unless that window belongs to Warden,
# so a user touching the mouse mid-run cannot have "y", Delete or Alt+F4 land in their browser.
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class Fg {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  public static uint Pid() { uint pid; GetWindowThreadProcessId(GetForegroundWindow(), out pid); return pid; }
  public static int[] Rect(IntPtr h) { RECT r; GetWindowRect(h, out r); return new int[] { r.Left, r.Top, r.Right, r.Bottom }; }
}
"@
[Fg]::SetProcessDPIAware() | Out-Null   # window rects and screen capture both in physical pixels
$script:target = $null
function Keys($k) {
    if ($script:target -and [Fg]::Pid() -ne $script:target.Id) {
        [Microsoft.VisualBasic.Interaction]::AppActivate($script:target.Id); Start-Sleep -Milliseconds 400
        if ([Fg]::Pid() -ne $script:target.Id) {
            Write-Output "ABORT  another app took the foreground; not sending '$k'. Keep hands off the keyboard/mouse and rerun."
            Get-Process -Name Warden, QrShow -ErrorAction SilentlyContinue | Stop-Process -Force
            exit 99
        }
    }
    [System.Windows.Forms.SendKeys]::SendWait($k)
}
# Screenshots cover only Warden's windows (main window + whatever Warden window is in front), never the rest of the desktop.
function Shot($name) {
    $rects = @()
    if ($script:target) {
        $script:target.Refresh()
        if ($script:target.MainWindowHandle -ne [IntPtr]::Zero) { $rects += ,([Fg]::Rect($script:target.MainWindowHandle)) }
        if ([Fg]::Pid() -eq $script:target.Id) { $rects += ,([Fg]::Rect([Fg]::GetForegroundWindow())) }
    }
    if ($rects.Count -eq 0) { return }
    $l = ($rects | ForEach-Object { $_[0] } | Measure-Object -Minimum).Minimum
    $t = ($rects | ForEach-Object { $_[1] } | Measure-Object -Minimum).Minimum
    $r = ($rects | ForEach-Object { $_[2] } | Measure-Object -Maximum).Maximum
    $b = ($rects | ForEach-Object { $_[3] } | Measure-Object -Maximum).Maximum
    $w = [Math]::Max(1, $r - $l); $h = [Math]::Max(1, $b - $t)
    $bmp = New-Object System.Drawing.Bitmap $w, $h
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($l, $t, 0, 0, (New-Object System.Drawing.Size $w, $h))
    $bmp.Save((Join-Path $dir "$name.png"), [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
}
function Activate($proc) { [Microsoft.VisualBasic.Interaction]::AppActivate($proc.Id); Start-Sleep -Milliseconds 400 }

# RFC 6238 reference implementation (SHA1, 6 digits, 30 s) for the secret JBSWY3DPEHPK3PXP, used to check copied codes.
function Base32Decode($s) {
    $alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; $bits = ""; 
    foreach ($c in $s.ToCharArray()) { $bits += [Convert]::ToString($alphabet.IndexOf($c), 2).PadLeft(5, '0') }
    $bytes = @(); for ($i = 0; $i + 8 -le $bits.Length; $i += 8) { $bytes += [Convert]::ToByte($bits.Substring($i, 8), 2) }
    return [byte[]]$bytes
}
function Totp($secretB32, $unix) {
    $key = Base32Decode $secretB32
    $counter = [math]::Floor($unix / 30)
    $msg = [BitConverter]::GetBytes([int64]$counter); [Array]::Reverse($msg)
    $h = New-Object System.Security.Cryptography.HMACSHA1 (,$key)
    $mac = $h.ComputeHash($msg)
    $o = [int]$mac[19] -band 0x0F
    # Cast to int before shifting: PowerShell keeps -shl results in the operand's type, so a [byte] shifted left is 0.
    $bin = (([int]$mac[$o] -band 0x7F) -shl 24) -bor ([int]$mac[$o+1] -shl 16) -bor ([int]$mac[$o+2] -shl 8) -bor [int]$mac[$o+3]
    return ($bin % 1000000).ToString().PadLeft(6, '0')
}

# ---------- 1. First run: create a vault (PIN bound to this PC's TPM, recommended default) ----------
$p = Start-Process -FilePath $exe -ArgumentList "--allow-capture --vault `"$vault`"" -PassThru
$script:target = $p
Start-Sleep -Seconds 3
Shot "01-create"
Keys $pass; Keys "{TAB}"; Keys $pass; Keys "{ENTER}"
Start-Sleep -Seconds 9                       # TPM key generation takes a few seconds
Shot "01b-recovery-key"
Keys " "; Start-Sleep -Milliseconds 300      # acknowledge checkbox (focused on open)
Keys "{ENTER}"; Start-Sleep -Seconds 2
Check (Test-Path $vault) "vault file created at $vault"
Check (-not $p.HasExited) "app still running after create"
# The header is plaintext JSON: confirm a tpm slot and a recovery slot exist.
$bytes = [IO.File]::ReadAllBytes($vault)
$hlen = [BitConverter]::ToUInt32($bytes, 5)
$headerJson = [Text.Encoding]::UTF8.GetString($bytes, 9, $hlen)
$header = $headerJson | ConvertFrom-Json
$slotTypes = ($header.Slots | ForEach-Object { $_.Type }) -join ","
Check ($slotTypes -match "tpm" -and $slotTypes -match "recovery") "vault has tpm + recovery slots ($slotTypes)"
$script:tpmKeyNames = @($header.Slots | Where-Object { $_.Type -eq "tpm" } | ForEach-Object { $_.KeyName })
Shot "02-empty"

# ---------- 2. Add manually ----------
Activate $p
Keys "^n"; Start-Sleep -Milliseconds 800
Keys "Manual Co"; Keys "{TAB}"; Keys "me"; Keys "{TAB}"; Keys "JBSWY3DPEHPK3PXP"; Keys "{ENTER}"
Start-Sleep -Seconds 1
Shot "03-manual-added"
$v1 = (Get-Item $vault).LastWriteTimeUtc

# ---------- 3. Add by pasting an otpauth:// link (HOTP, to cover that type too) ----------
Set-Clipboard -Value "otpauth://hotp/Hotp%20Inc:token?secret=JBSWY3DPEHPK3PXP&counter=0&issuer=Hotp%20Inc"
Activate $p
Keys "^n"; Start-Sleep -Milliseconds 800
Keys "%p"; Start-Sleep -Milliseconds 800
Shot "04-pasted"
Keys "{ENTER}"; Start-Sleep -Seconds 1
Shot "05-paste-added"

# ---------- 4. Add by scanning a QR code on screen ----------
$qr = Start-Process -FilePath $qrExe -ArgumentList "otpauth://totp/Scanned%20Service:qr-test?secret=ORSXG5BAON2HE2LOM4&issuer=Scanned%20Service 60" -PassThru
Start-Sleep -Seconds 2
Activate $p
Keys "^n"; Start-Sleep -Milliseconds 800
Keys "%s"; Start-Sleep -Seconds 3
Shot "06-scanned"
Keys "{ENTER}"; Start-Sleep -Seconds 1
Stop-Process -Id $qr.Id -Force -ErrorAction SilentlyContinue
Activate $p
Shot "07-three-accounts"
Check ((Get-Item $vault).LastWriteTimeUtc -gt $v1) "vault re-saved after adds"

# ---------- 5. Copy a code via search + Enter, verify against reference TOTP ----------
Set-Clipboard -Value "sentinel"
Keys "^f"; Keys "Manual"; Start-Sleep -Milliseconds 400
$unix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()   # not Get-Date -UFormat %s: PS 5.1 returns local time there
Keys "{ENTER}"; Start-Sleep -Milliseconds 600
Shot "08-copied"
$clip = (Get-Clipboard -Raw)
$expected = @((Totp "JBSWY3DPEHPK3PXP" $unix), (Totp "JBSWY3DPEHPK3PXP" ($unix + 1)), (Totp "JBSWY3DPEHPK3PXP" ($unix - 1)))
Check ($expected -contains $clip) "copied code '$clip' matches reference TOTP $($expected -join '/')"

# ---------- 6. Clipboard auto-clear after 20 s ----------
Start-Sleep -Seconds 22
$after = try { Get-Clipboard -Raw } catch { "" }
Check ($after -ne $clip) "clipboard cleared after 20 s (now: '$after')"

# ---------- 7. Edit via F2 ----------
Activate $p
Keys "^f"; Keys "Manual"; Start-Sleep -Milliseconds 400
Keys "{DOWN}"; Start-Sleep -Milliseconds 300
Keys "{F2}"; Start-Sleep -Milliseconds 800
Shot "09-edit"
Keys "{END}"; Keys "-edited"; Keys "{ENTER}"; Start-Sleep -Seconds 1
Shot "10-edited"

# ---------- 8. Delete via Delete key + confirm ----------
Keys "^f"; Keys "Hotp"; Start-Sleep -Milliseconds 400
Keys "{DOWN}"; Start-Sleep -Milliseconds 300
Keys "{DEL}"; Start-Sleep -Milliseconds 800
Shot "11-delete-confirm"
Keys "y"; Start-Sleep -Seconds 1
Keys "^f"; Keys "{ESC}"; Start-Sleep -Milliseconds 400
Shot "12-deleted"

# ---------- 9. Lock, wrong PIN, right PIN ----------
Keys "^l"; Start-Sleep -Seconds 1
Shot "13-locked"
Keys "definitely-wrong-pin"; Keys "{ENTER}"; Start-Sleep -Seconds 3
Shot "14-wrong-pin"
Check (-not $p.HasExited) "app survives wrong PIN"
Keys $pass; Keys "{ENTER}"; Start-Sleep -Seconds 4
Shot "15-unlocked-again"
Check (-not $p.HasExited) "app running after relock/unlock"

# ---------- 10. Settings open/close ----------
Activate $p
Keys "^,"; Start-Sleep -Seconds 1
Shot "16-settings"
Keys "{ESC}"; Start-Sleep -Milliseconds 600

# ---------- 11. Close the main window (same path as the title-bar X), then reopen and confirm persistence ----------
Activate $p
$p.CloseMainWindow() | Out-Null
$exited = $p.WaitForExit(8000)
Check $exited "app exits when the main window is closed"
Check ($exited -and $p.ExitCode -eq 0) "exit code 0 (was $($p.ExitCode))"
Check (Test-Path "$vault.bak") "previous vault version kept as .bak"

$p2 = Start-Process -FilePath $exe -ArgumentList "--allow-capture --vault `"$vault`"" -PassThru
$script:target = $p2
Start-Sleep -Seconds 3
Keys $pass; Keys "{ENTER}"; Start-Sleep -Seconds 4
Shot "17-reopened"
Check (-not $p2.HasExited) "reopened and unlocked"
Stop-Process -Id $p2.Id -Force -ErrorAction SilentlyContinue

# ---------- cleanup: remove the TPM keys this run created (never touch others) ----------
Add-Type -AssemblyName System.Security
$pcp = New-Object System.Security.Cryptography.CngProvider("Microsoft Platform Crypto Provider")
foreach ($name in $script:tpmKeyNames) {
    try {
        if ([System.Security.Cryptography.CngKey]::Exists($name, $pcp, [System.Security.Cryptography.CngKeyOpenOptions]::Silent)) {
            [System.Security.Cryptography.CngKey]::Open($name, $pcp, [System.Security.Cryptography.CngKeyOpenOptions]::Silent).Delete()
            Write-Output "cleaned TPM key $name"
        }
    } catch { Write-Output "could not clean TPM key $name : $($_.Exception.Message)" }
}

Write-Output ""
Write-Output "Failures: $script:fails   (screenshots: $dir)"
exit $script:fails
