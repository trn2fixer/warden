# UI check that never types: drives Warden through UI Automation patterns (Invoke, Value, Toggle) instead of
# keystrokes, so it is safe to run while the PC is in use. It uses a throwaway seeded vault, moves Warden's
# windows off the monitors, and takes pictures of Warden's own windows only (PrintWindow), into
# %TEMP%\warden-check\shots. One step shows a small QR code window at the top left of the screen for a few
# seconds and lets Warden read the screen, the way its Scan button does (the capture is never saved).
# Exit code 0 = every check passed.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File tools\ui-check.ps1
#        powershell -NoProfile -ExecutionPolicy Bypass -File tools\ui-check.ps1 -ExePath dist\publish\Warden.exe   # check a release build
param([string]$ExePath = '')
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @"
using System; using System.Runtime.InteropServices; using System.Drawing;
public static class WardenCheck {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr h, uint msg, IntPtr w, string l);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
  // Window messages, not keystrokes: they go to one control whatever has the keyboard focus.
  public static void SetEditText(IntPtr edit, string text) { SendMessage(edit, 0x000C, IntPtr.Zero, text); }   // WM_SETTEXT
  public static void PressButton(IntPtr button) { PostMessage(button, 0x00F5, IntPtr.Zero, IntPtr.Zero); }     // BM_CLICK
  // WM_COMMAND with the button's control id (IDOK 1, IDYES 6, IDNO 7): what the dialog gets when the button is clicked.
  public static void PressDialogButton(IntPtr dialog, int id, IntPtr button) { PostMessage(dialog, 0x0111, (IntPtr)id, button); }
  public static void MoveTo(IntPtr h, int x, int y) { SetWindowPos(h, IntPtr.Zero, x, y, 0, 0, 0x0001 | 0x0004 | 0x0010); }
  public static int Left(IntPtr h) { RECT r; GetWindowRect(h, out r); return r.L; }
  public static Bitmap Shot(IntPtr h) {
    RECT r; GetWindowRect(h, out r); int w = r.R - r.L, hh = r.B - r.T; if (w <= 0 || hh <= 0) return null;
    var bmp = new Bitmap(w, hh);
    using (var g = Graphics.FromImage(bmp)) { IntPtr dc = g.GetHdc(); PrintWindow(h, dc, 2); g.ReleaseHdc(dc); }
    return bmp;
  }
  // How many clearly different colours a picture has (sampled). A blocked capture is one flat colour.
  public static int Colours(Bitmap b) {
    var seen = new System.Collections.Generic.HashSet<int>();
    for (int y = 4; y < b.Height; y += 9) for (int x = 4; x < b.Width; x += 9) seen.Add(b.GetPixel(x, y).ToArgb() & 0x00F0F0F0);
    return seen.Count;
  }
}
"@
[WardenCheck]::SetProcessDPIAware() | Out-Null

$root = Split-Path $PSScriptRoot -Parent
$dir = Join-Path $env:TEMP 'warden-check'
$shots = Join-Path $dir 'shots'
if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
New-Item -ItemType Directory -Force -Path $shots | Out-Null
$vault = Join-Path $dir 'vault.wrdn'
$pass = 'ui-check-passphrase-not-secret'
$exe = Join-Path $root 'src\Warden.App\bin\Debug\net8.0-windows\Warden.exe'
if ($ExePath) { $exe = (Resolve-Path $ExePath).Path }
Write-Output "Checking $exe"
$qrExe = Join-Path $root 'tools\QrShow\bin\Debug\net8.0-windows\QrShow.exe'
$offX = [System.Windows.Forms.SystemInformation]::VirtualScreen.Right + 400

$script:fails = 0
function Check([bool]$ok, [string]$what) {
    if ($ok) { Write-Output "PASS  $what" } else { $script:fails++; Write-Output "FAIL  $what" }
}

# ---------- UI Automation helpers ----------
$AE = [System.Windows.Automation.AutomationElement]
$TS = [System.Windows.Automation.TreeScope]
$CT = [System.Windows.Automation.ControlType]
function Cond($prop, $value) { New-Object System.Windows.Automation.PropertyCondition $prop, $value }
function TopWindows { @($AE::RootElement.FindAll($TS::Children, (Cond $AE::ProcessIdProperty $script:p.Id))) }
function Park { foreach ($w in TopWindows) { $h = [IntPtr]$w.Current.NativeWindowHandle; if ($h -ne [IntPtr]::Zero -and [WardenCheck]::Left($h) -lt $offX) { [WardenCheck]::MoveTo($h, $offX, 120) } } }
function FindIn($cond, [int]$timeoutSec = 12) {
    $until = (Get-Date).AddSeconds($timeoutSec)
    do {
        foreach ($w in TopWindows) {
            if ($w.FindFirst($TS::Element, $cond)) { return $w }
            $hit = $w.FindFirst($TS::Descendants, $cond)
            if ($hit) { return $hit }
        }
        Start-Sleep -Milliseconds 200
    } while ((Get-Date) -lt $until)
    return $null
}
function ById([string]$id, [int]$timeoutSec = 12) { FindIn (Cond $AE::AutomationIdProperty $id) $timeoutSec }
function ByName([string]$name, [int]$timeoutSec = 12) { FindIn (Cond $AE::NameProperty $name) $timeoutSec }
function Gone([string]$id, [int]$timeoutSec = 8) {
    $until = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $until) { if (-not (ById $id 0)) { return $true }; Start-Sleep -Milliseconds 200 }
    return $false
}
function ByNamePrefix([string]$prefix, $type, [int]$timeoutSec = 12) {
    $until = (Get-Date).AddSeconds($timeoutSec)
    do {
        foreach ($w in TopWindows) {
            foreach ($el in @($w.FindAll($TS::Descendants, (Cond $AE::ControlTypeProperty $type)))) {
                if ($el.Current.Name -like "$prefix*") { return $el }
            }
        }
        Start-Sleep -Milliseconds 200
    } while ((Get-Date) -lt $until)
    return $null
}
function Click($el) { $el.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() }
function SetText($el, [string]$text) { $el.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($text) }
function Texts($el) { @($el.FindAll($TS::Descendants, (Cond $AE::ControlTypeProperty $CT::Text))) | ForEach-Object { $_.Current.Name } }
function Rows { $list = ById 'List'; if (-not $list) { return @() }; @($list.FindAll($TS::Children, (Cond $AE::ControlTypeProperty $CT::ListItem))) }
function RowTitled([string]$title) { foreach ($r in Rows) { if ((Texts $r) -contains $title) { return $r } }; return $null }
function CountText { $c = ById 'CountText' 5; if ($c) { $c.Current.Name } else { '' } }
function WaitCount([string]$expected, [int]$timeoutSec = 8) {
    $until = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $until) { if ((CountText) -eq $expected) { return $true }; Start-Sleep -Milliseconds 250 }
    return $false
}
function Shot([string]$name, $el) {
    $w = $el
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
    while ($w -and $w.Current.NativeWindowHandle -eq 0) { $w = $walker.GetParent($w) }
    if (-not $w) { return $null }
    $bmp = [WardenCheck]::Shot([IntPtr]$w.Current.NativeWindowHandle)
    if ($bmp) { $bmp.Save((Join-Path $shots "$name.png"), [System.Drawing.Imaging.ImageFormat]::Png) }
    return $bmp
}
# A Win32 message box of ours: presses the named button (Yes, No, OK; with several names, whichever the box has)
# and returns "[button] text of the box". Its controls are found by window class because UI Automation does
# not always type them as buttons.
function AnswerBox([string]$caption, [string[]]$button, [int]$timeoutSec = 12) {
    $until = (Get-Date).AddSeconds($timeoutSec)
    do {
        foreach ($w in TopWindows) {
            $boxes = @($w.FindAll($TS::Descendants, (Cond $AE::ClassNameProperty '#32770')))
            if ($w.Current.ClassName -eq '#32770') { $boxes += $w }
            foreach ($b in $boxes) {
                if ($b.Current.Name -ne $caption -or $b.Current.NativeWindowHandle -eq 0) { continue }
                $kids = @($b.FindAll($TS::Descendants, [System.Windows.Automation.Condition]::TrueCondition))
                $text = ($kids | Where-Object { $_.Current.ClassName -eq 'Static' } | ForEach-Object { $_.Current.Name } | Where-Object { $_ }) -join "`n"
                $btn = $kids | Where-Object { $_.Current.ClassName -eq 'Button' -and $_.Current.Name -in $button } | Select-Object -First 1
                $id = 0
                if ($btn -and [int]::TryParse($btn.Current.AutomationId, [ref]$id) -and $id -gt 0) {
                    $pressed = $btn.Current.Name
                    [WardenCheck]::PressDialogButton([IntPtr]$b.Current.NativeWindowHandle, $id, [IntPtr]$btn.Current.NativeWindowHandle)
                    Start-Sleep -Milliseconds 500
                    return "[$pressed] $text"
                }
            }
        }
        Start-Sleep -Milliseconds 200
    } while ((Get-Date) -lt $until)
    return $null
}
# The standard Open dialog: put the path into "File name" and press Open. Its controls are plain Win32
# ones (the edit is control id 1148, Open is id 1), reached here through their window handles.
function PickFile([string]$path, [int]$timeoutSec = 15) {
    $until = (Get-Date).AddSeconds($timeoutSec)
    do {
        foreach ($w in TopWindows) {
            $dialogs = @($w.FindAll($TS::Descendants, (Cond $AE::ClassNameProperty '#32770'))) + $w
            foreach ($d in $dialogs) {
                if ($d.Current.ClassName -ne '#32770') { continue }
                $edit = $d.FindFirst($TS::Descendants, (New-Object System.Windows.Automation.AndCondition (Cond $AE::ClassNameProperty 'Edit'), (Cond $AE::AutomationIdProperty '1148')))
                $open = $d.FindFirst($TS::Descendants, (New-Object System.Windows.Automation.AndCondition (Cond $AE::ClassNameProperty 'Button'), (Cond $AE::AutomationIdProperty '1')))
                if ($edit -and $open -and $edit.Current.NativeWindowHandle -ne 0 -and $open.Current.NativeWindowHandle -ne 0) {
                    [WardenCheck]::SetEditText([IntPtr]$edit.Current.NativeWindowHandle, $path)
                    Start-Sleep -Milliseconds 300
                    [WardenCheck]::PressButton([IntPtr]$open.Current.NativeWindowHandle)
                    Start-Sleep -Milliseconds 700
                    return $true
                }
            }
        }
        Start-Sleep -Milliseconds 300
    } while ((Get-Date) -lt $until)
    return $false
}
function OpenSettings { Click (ByName ([string][char]0xE713)); $s = ByName 'Settings'; Park; return $s }
function CloseSettings { Click (ByName 'Done'); Start-Sleep -Milliseconds 600 }
# Opens a row's "..." menu and picks an item. A menu closes by itself when another program is clicked, which
# happens when the PC is in use during the run, so this tries a few times.
function MenuOf($row, [string]$itemPrefix) {
    $more = $row.FindFirst($TS::Descendants, (New-Object System.Windows.Automation.AndCondition (Cond $AE::ControlTypeProperty $CT::Button), (Cond $AE::NameProperty ([string][char]0xE712))))
    for ($try = 1; $try -le 4; $try++) {
        try {
            Click $more
            $item = ByNamePrefix $itemPrefix $CT::MenuItem 3
            if ($item) { Click $item; Start-Sleep -Milliseconds 300; return $true }
        } catch { Start-Sleep -Milliseconds 300 }
    }
    return $false
}

# ---------- prepare ----------
Push-Location $root
try {
    foreach ($proj in 'src\Warden.App', 'tools\SeedVault', 'tools\QrShow') {
        cmd /c "dotnet build $proj -c Debug -nologo -v q > `"$dir\build.txt`" 2>&1"
        if ($LASTEXITCODE -ne 0) { Get-Content "$dir\build.txt" -Tail 15; throw "build failed: $proj" }
    }
    cmd /c "dotnet run --project tools\SeedVault -c Debug --no-build -- `"$vault`" $pass > `"$dir\seed.txt`" 2>&1"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $vault)) { Get-Content "$dir\seed.txt" -Tail 10; throw 'seeding the vault failed' }
} finally { Pop-Location }

$script:p = $null
try {
    # ---------- 1. unlock ----------
    $script:p = Start-Process -FilePath $exe -ArgumentList "--allow-capture --vault `"$vault`"" -PassThru
    $unlock = ById 'UnlockButton' 25
    Check ([bool]$unlock) 'unlock screen appears'
    Park
    SetText (ById 'SecretBox') 'wrong-passphrase'
    Click $unlock
    $err = ById 'ErrorText' 25
    Check ($err -and $err.Current.Name.Length -gt 0 -and -not (ById 'SearchBox' 1)) "wrong passphrase is refused ($($err.Current.Name))"
    SetText (ById 'SecretBox') $pass
    Click (ById 'UnlockButton')
    $search = ById 'SearchBox' 30
    Check ([bool]$search) 'right passphrase opens the vault'
    Park
    Start-Sleep -Milliseconds 800

    # ---------- 2. list: pinned first, Steam code shape, HOTP ----------
    $rows = Rows
    Check ($rows.Count -eq 5) "five seeded accounts are listed ($($rows.Count))"
    Check ((CountText) -eq '5 accounts') "status bar counts them ($(CountText))"
    $first = Texts $rows[0]
    Check ($first -contains 'Proton') 'the pinned account comes first'
    $steam = Texts (RowTitled 'Steam')
    $steamCode = $steam | Where-Object { $_ -cmatch '^[2-9BCDFGHJKMNPQRTVWXY]{5}$' }
    Check ([bool]$steamCode) "Steam Guard row shows a five-character Steam code ($steamCode)"
    $github = Texts (RowTitled 'GitHub')
    Check ([bool]($github | Where-Object { $_ -match '^\d{3} \d{3}$' })) 'six-digit code is grouped 3+3'
    $cf = Texts (RowTitled 'Cloudflare')
    Check ([bool]($cf | Where-Object { $_ -match '^\d{4} \d{4}$' })) 'eight-digit code is grouped 4+4'
    $main = ById 'List'
    $shot = Shot '1-main' $main
    Check ($shot -and [WardenCheck]::Colours($shot) -gt 8) 'main window can be pictured when started with --allow-capture'

    # ---------- 3. settings: hide codes; capture switch disabled by --allow-capture ----------
    $settings = OpenSettings
    Check ([bool]$settings) 'Settings opens'
    Shot '2-settings' (ById 'HideCodesBox') | Out-Null
    $block = ById 'BlockCaptureBox'
    Check ($block -and -not $block.Current.IsEnabled) 'capture switch is disabled while --allow-capture is in force'
    $version = ById 'VersionText'
    Check ($version -and $version.Current.Name -match '^Warden \d+\.\d+\.\d+$') "Settings shows the version ($($version.Current.Name))"
    Check ([bool](ByName 'Open-source licenses' 2)) 'license notices are shipped next to the app'
    (ById 'HideCodesBox').GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle()
    CloseSettings
    Start-Sleep -Milliseconds 800
    $masked = Texts (RowTitled 'GitHub')
    Check ([bool]($masked | Where-Object { $_ -eq ([string][char]0x2022 * 3 + ' ' + [string][char]0x2022 * 3) })) 'codes show as dots once "hide codes" is on'
    Shot '3-hidden' (ById 'List') | Out-Null
    $settings = OpenSettings
    (ById 'HideCodesBox').GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle()
    CloseSettings
    Start-Sleep -Milliseconds 800
    Check ([bool]((Texts (RowTitled 'GitHub')) | Where-Object { $_ -match '^\d{3} \d{3}$' })) 'codes come back when it is turned off'

    # ---------- 4. import an Aegis file (2 new, 1 already there, 1 unsupported) ----------
    $aegis = Join-Path $dir 'aegis-export.json'
    [IO.File]::WriteAllText($aegis, @'
{ "version": 1, "header": { "slots": null, "params": null },
  "db": { "version": 3, "entries": [
    { "type": "totp", "name": "alice", "issuer": "Aegis One", "favorite": false, "info": { "secret": "MFRGGZDFMZTWQ2LK", "algo": "SHA1", "digits": 6, "period": 30 } },
    { "type": "totp", "name": "bob", "issuer": "Aegis Two", "favorite": true, "info": { "secret": "NBSWY3DPEB3W64TMMQ", "algo": "SHA256", "digits": 8, "period": 60 } },
    { "type": "totp", "name": "trn2fixer", "issuer": "GitHub", "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 6, "period": 30 } },
    { "type": "motp", "name": "old", "issuer": "mOTP thing", "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "MD5", "digits": 6, "period": 10 } } ] } }
'@)
    $settings = OpenSettings
    Click (ByNamePrefix 'Import a file' $CT::Button)
    Check (PickFile $aegis) 'file picker takes the Aegis export'
    $text = AnswerBox 'Import accounts' 'Yes'
    Check ($text -match 'Aegis' -and $text -match '2 new' -and $text -match '1 already' -and $text -match 'Skipped \(1\)' -and $text -notmatch 'JBSWY') "import summary is right: $(($text -replace '\s+', ' '))"
    $text2 = AnswerBox 'Import accounts' 'No'
    Check ($text2 -match 'Delete it anyway' -and (Test-Path $aegis)) 'offers to delete the export, keeps it on No'
    $info = ById 'InfoText' 6
    Check ($info -and $info.Current.Name -eq 'Imported 2 accounts.') "Settings reports the import ($($info.Current.Name))"
    CloseSettings
    Check (WaitCount '7 accounts') "list grows to seven ($(CountText))"
    Check ((Texts (Rows)[0]) -contains 'Aegis Two') 'an imported favorite arrives pinned'

    # ---------- 5. import a picture of a Google Authenticator export code ----------
    $png = Join-Path $dir 'google-export.png'
    $link = 'otpauth-migration://offline?data=CigKEPqlBekzoNEukL7qlsjBCDYSDnBpQHJhc3BiZXJyeXBpIAEoATACCjUKEPqlBekzoNEukL7qlsjBCDYSDnBpQHJhc3BiZXJyeXBpGgtyYXNwYmVycnlwaSABKAEwAhABGAEgACiQ7OOa%2Bf%2F%2F%2F%2F8B'
    Start-Process -FilePath $qrExe -ArgumentList "`"$link`" --png `"$png`"" -Wait
    Check (Test-Path $png) 'made a picture of a real Google Authenticator export code'
    $settings = OpenSettings
    Click (ByNamePrefix 'Import a file' $CT::Button)
    Check (PickFile $png) 'file picker takes the picture'
    $text = AnswerBox 'Import accounts' 'Yes'
    Check ($text -match 'Google Authenticator' -and $text -match '1 new') "picture import summary is right: $(($text -replace '\s+', ' '))"
    $text2 = AnswerBox 'Import accounts' 'Yes'
    Start-Sleep -Milliseconds 500
    Check ($text2 -match 'Delete it now' -and -not (Test-Path $png)) 'deletes the picture when asked to'
    CloseSettings
    Check (WaitCount '8 accounts') "list grows to eight ($(CountText))"
    Check ([bool](RowTitled 'pi@raspberrypi')) 'the Google account is in the list'
    $total = 8

    # ---------- 5b. scan a QR code that is on screen (shows a small QR window on top for a few seconds) ----------
    $scanLink = 'otpauth://totp/Scanned%20Service:qr-test?secret=ORSXG5BAON2HE2LOM4&issuer=Scanned%20Service'
    $qr = Start-Process -FilePath $qrExe -ArgumentList "`"$scanLink`" 30 --topmost" -PassThru
    Start-Sleep -Seconds 2
    $settings = OpenSettings
    Click (ByNamePrefix 'Scan export QR' $CT::Button)
    # Either the import summary (Yes) or a notice that nothing was found (OK).
    $text = AnswerBox 'Import accounts' @('Yes', 'OK') 20
    Check ($text -like '`[Yes`]*' -and $text -match 'otpauth links' -and $text -match '1 new') "scanning the screen finds the QR code: $(($text -replace '\s+', ' '))"
    if ($text -like '`[Yes`]*') { $total = 9 }
    if (-not $qr.HasExited) { Stop-Process -Id $qr.Id -Force -ErrorAction SilentlyContinue }
    CloseSettings
    Check (WaitCount "$total accounts") "list has $total accounts after the scan ($(CountText))"
    $mainHandle = [IntPtr](TopWindows | Select-Object -First 1).Current.NativeWindowHandle
    Check ([WardenCheck]::Left($mainHandle) -ge $offX) 'Warden returns to where it was after the scan'

    # ---------- 6. show a QR code and read it back ----------
    $zx = Join-Path $env:USERPROFILE '.nuget\packages\zxing.net\0.16.11\lib\net48\zxing.dll'
    Check (MenuOf (RowTitled 'Proton') 'Show QR code') 'row menu has Show QR code'
    AnswerBox 'Show QR code' 'Yes' | Out-Null
    $qrWin = ByName 'Setup QR code' 8
    Check ([bool]$qrWin) 'QR window opens'
    Park; Start-Sleep -Milliseconds 700
    $qrShot = Shot '4-qr' $qrWin
    if ($qrShot -and (Test-Path $zx)) {
        Add-Type -Path $zx
        $decoded = (New-Object ZXing.BarcodeReader).Decode($qrShot)
        Check ($decoded -and $decoded.Text -like 'otpauth://totp/Proton:warden-test?secret=KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ*') "the QR code scans back to the account's setup link"
    } else { Check $false 'could not picture the QR window' }
    Click (ById 'DoneButton')
    Start-Sleep -Milliseconds 500

    # ---------- 7. delete, then undo ----------
    Check (MenuOf (RowTitled 'Aegis One') 'Delete') 'row menu has Delete'
    AnswerBox 'Delete account' 'Yes' | Out-Null
    Check (WaitCount "$($total - 1) accounts") 'deleted account leaves the list'
    $undo = ById 'UndoButton' 5
    Check ([bool]$undo) 'Undo bar is offered'
    Click $undo
    Check (WaitCount "$total accounts") 'Undo brings the account back'
    Check ([bool]((Texts (RowTitled 'Aegis One')) | Where-Object { $_ -match '^\d{3} \d{3}$' })) 'and it shows codes again'

    # ---------- 8. pin ----------
    Check (MenuOf (RowTitled 'GitHub') 'Pin to top') 'row menu has Pin to top'
    Start-Sleep -Milliseconds 800
    $firstThree = (Rows | Select-Object -First 3 | ForEach-Object { $t = Texts $_; ($t | Where-Object { $_ -in 'Aegis Two', 'GitHub', 'Proton' }) }) -join ','
    Check ($firstThree -eq 'Aegis Two,GitHub,Proton') "pinned accounts lead, in name order ($firstThree)"
    Shot '5-final' (ById 'List') | Out-Null

    # ---------- 9. search ----------
    SetText (ById 'SearchBox') 'aegis'
    Check (WaitCount ([string]("$total accounts " + [char]0xB7 + ' 2 shown'))) "search narrows the list ($(CountText))"
    SetText (ById 'SearchBox') ''

    # ---------- 10. lock, reopen: everything was saved ----------
    Click (ByName ([string][char]0xE72E))
    $unlock = ById 'UnlockButton' 10
    Check ($unlock -and -not (ById 'SearchBox' 1)) 'Lock returns to the unlock screen'
    Park
    SetText (ById 'SecretBox') $pass
    Click $unlock
    Check ([bool](ById 'SearchBox' 30)) 'unlocks again'
    Park
    Check (WaitCount "$total accounts") "every account was saved ($(CountText))"
    Stop-Process -Id $script:p.Id -Force
    $script:p.WaitForExit(5000) | Out-Null

    # ---------- 11. capture protection: without the switch, pictures of Warden come out blank ----------
    $script:p = Start-Process -FilePath $exe -ArgumentList "--vault `"$vault`"" -PassThru
    $unlock = ById 'UnlockButton' 25
    Park; Start-Sleep -Milliseconds 800
    $blocked = Shot '6-blocked-unlock' $unlock
    $colours = if ($blocked) { [WardenCheck]::Colours($blocked) } else { -1 }
    Check ($colours -ge 0 -and $colours -le 2) "unlock screen is blank in a capture by default ($colours colours)"
    SetText (ById 'SecretBox') $pass
    Click $unlock
    $search = ById 'SearchBox' 30
    Park; Start-Sleep -Milliseconds 800
    $blockedMain = Shot '7-blocked-main' $search
    $colours = if ($blockedMain) { [WardenCheck]::Colours($blockedMain) } else { -1 }
    Check ($colours -ge 0 -and $colours -le 2) "main window is blank in a capture by default ($colours colours)"
    $settings = OpenSettings
    $block = ById 'BlockCaptureBox'
    Check ($block -and $block.Current.IsEnabled) 'capture switch is available'
    $block.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle()
    Start-Sleep -Milliseconds 600
    $open = Shot '8-unblocked-settings' $block
    Check ($open -and [WardenCheck]::Colours($open) -gt 8) 'turning the switch off makes Warden capturable at once'
    $block.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle()
    Start-Sleep -Milliseconds 600
    $again = Shot '9-reblocked-settings' $block
    Check ($again -and [WardenCheck]::Colours($again) -le 2) 'and turning it back on blanks it again'
    CloseSettings
}
catch {
    $script:fails++
    Write-Output "ERROR $($_.Exception.Message)  (line $($_.InvocationInfo.ScriptLineNumber))"
}
finally {
    if ($script:p -and -not $script:p.HasExited) { Stop-Process -Id $script:p.Id -Force -ErrorAction SilentlyContinue }
    Remove-Item $vault, "$vault.bak" -Force -ErrorAction SilentlyContinue
}
Write-Output ''
Write-Output ("{0}: {1} failed. Pictures: {2}" -f $(if ($script:fails) { 'FAILED' } else { 'ALL PASSED' }), $script:fails, $shots)
exit $script:fails
