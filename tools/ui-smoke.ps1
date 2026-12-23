# UI smoke test: seeds a vault, launches Warden against it, types the passphrase, screenshots the main window.
# Usage: powershell -File tools/ui-smoke.ps1 [-KeepOpen]
param([switch]$KeepOpen, [string]$SyncUrl = "")
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$vault = Join-Path $env:TEMP "warden-smoke\vault.wrdn"
$shots = Join-Path $env:TEMP "warden-smoke"
New-Item -ItemType Directory -Force -Path $shots | Out-Null
$pass = "smoke-test-passphrase"

$seedArgs = @($vault, $pass)
if ($SyncUrl) { $seedArgs += $SyncUrl }
dotnet run --project (Join-Path $root "tools\SeedVault") -c Debug -- @seedArgs | Out-Host

$exe = Join-Path $root "src\Warden.App\bin\Debug\net8.0-windows\Warden.exe"
$p = Start-Process -FilePath $exe -ArgumentList "--allow-capture --vault `"$vault`"" -PassThru
Start-Sleep -Seconds 3

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
function Shot($name) {
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
    $file = Join-Path $shots "$name.png"
    $bmp.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    Write-Output "shot: $file"
}

Shot "1-unlock"
[System.Windows.Forms.SendKeys]::SendWait($pass)
[System.Windows.Forms.SendKeys]::SendWait("{ENTER}")
Start-Sleep -Seconds 4          # Argon2id + window
Shot "2-main"
# Scan path: put a QR code window on screen first, bring Warden back to the front, open Add, press Alt+S.
$qr = Start-Process -FilePath (Join-Path $root "tools\QrShow\bin\Debug\net8.0-windows\QrShow.exe") -ArgumentList "otpauth://totp/Scanned%20Service:qr-test?secret=ORSXG5BAON2HE2LOM4&issuer=Scanned%20Service 40" -PassThru
Start-Sleep -Seconds 2
Add-Type -AssemblyName Microsoft.VisualBasic
[Microsoft.VisualBasic.Interaction]::AppActivate($p.Id)
Start-Sleep -Milliseconds 500
[System.Windows.Forms.SendKeys]::SendWait("^n")
Start-Sleep -Seconds 1
Shot "3-add"
[System.Windows.Forms.SendKeys]::SendWait("%s")
Start-Sleep -Seconds 3
Shot "3b-scanned"
[System.Windows.Forms.SendKeys]::SendWait("{ENTER}")
Start-Sleep -Seconds 1
Shot "3c-saved"
Stop-Process -Id $qr.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
[Microsoft.VisualBasic.Interaction]::AppActivate($p.Id)
Start-Sleep -Milliseconds 300
[System.Windows.Forms.SendKeys]::SendWait("^,")
Start-Sleep -Seconds 1
Shot "4-settings"
[System.Windows.Forms.SendKeys]::SendWait("{ESC}")
Start-Sleep -Milliseconds 500

if (-not $KeepOpen) { Stop-Process -Id $p.Id -Force; Write-Output "Warden exited: $(-not (Get-Process -Id $p.Id -ErrorAction SilentlyContinue))" }
