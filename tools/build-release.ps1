<#
.SYNOPSIS  Build a Warden release: publish the app, compile the installer, optionally install it.
.DESCRIPTION
  By default the installer is self-contained: it carries the .NET runtime, so it works on a PC that has
  never had .NET installed (about 60 MB). -FrameworkDependent builds the small variant (about 2 MB) that
  needs the .NET 8 Desktop Runtime x64 to be installed already; its file name ends in "-needs-dotnet".
.EXAMPLE   powershell -File tools\build-release.ps1                      # version from Warden.App.csproj
.EXAMPLE   powershell -File tools\build-release.ps1 -Install             # build, then install silently for this user
.EXAMPLE   powershell -File tools\build-release.ps1 -FrameworkDependent  # the small variant
#>
param([switch]$Install, [switch]$FrameworkDependent)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }
$root = Split-Path -Parent $here
Set-Location $root

$csproj = Join-Path $root 'src\Warden.App\Warden.App.csproj'
$Version = ([xml][IO.File]::ReadAllText($csproj)).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
if (-not $Version) { throw "No <Version> in $csproj" }
$selfContained = if ($FrameworkDependent) { 'false' } else { 'true' }
$suffix = if ($FrameworkDependent) { '-needs-dotnet' } else { '' }

"== Publishing Warden $Version ($(if ($FrameworkDependent) { 'needs the .NET 8 Desktop Runtime' } else { 'self-contained' }))"
$pub = Join-Path $root 'dist\publish'
if (Test-Path $pub) { Remove-Item -Recurse -Force $pub }
# Native libraries stay as files next to Warden.exe (not unpacked to %TEMP% at start-up).
dotnet publish $csproj -c Release -r win-x64 --self-contained $selfContained -p:PublishSingleFile=true -p:DebugType=none -o $pub --nologo -v q
if ($LASTEXITCODE -ne 0) { throw "publish failed ($LASTEXITCODE)" }
foreach ($f in 'Warden.exe', 'libsodium.dll', 'THIRD-PARTY-NOTICES.txt') { if (-not (Test-Path (Join-Path $pub $f))) { throw "missing $f in publish output" } }
"   $((Get-ChildItem $pub -Recurse -File | Measure-Object).Count) files, $([math]::Round((Get-ChildItem $pub -Recurse -File | Measure-Object Length -Sum).Sum / 1MB, 1)) MB"

"== Compiling installer"
$iscc = "$env:LOCALAPPDATA\Programs\InnoSetup6\ISCC.exe"
if (-not (Test-Path $iscc)) { throw "Inno Setup not found at $iscc" }
& $iscc /Q "/DAppVersion=$Version" "/DSuffix=$suffix" (Join-Path $root 'installer\Warden.iss')
if ($LASTEXITCODE -ne 0) { throw "ISCC failed ($LASTEXITCODE)" }
$setup = Join-Path $root "dist\WardenSetup-$Version$suffix.exe"
"   $setup ($([math]::Round((Get-Item $setup).Length / 1MB, 1)) MB)"

# One line per installer of this version that is in dist\ (both variants if both were built).
$sums = Get-ChildItem (Join-Path $root 'dist') -Filter "WardenSetup-$Version*.exe" | Sort-Object Name |
    ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash)  $($_.Name)" }
$sums | Set-Content (Join-Path $root 'dist\SHA256SUMS.txt') -Encoding ASCII

$signature = Get-AuthenticodeSignature $setup
if ($signature.Status -ne 'Valid') { "   Not code-signed: Windows SmartScreen will warn people who download it. Sign Warden.exe and the installer before a public release." }

if ($Install) {
    "== Installing for this user"
    $p = Start-Process $setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/TASKS=desktopicon' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "installer exit code $($p.ExitCode)" }
    "   installed to $env:LOCALAPPDATA\Programs\Warden"
}
