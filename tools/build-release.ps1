<#
.SYNOPSIS  Build a Warden release: publish single-file exe, compile the installer, optionally install it.
.EXAMPLE   powershell -File tools\build-release.ps1            # version from Warden.App.csproj
.EXAMPLE   powershell -File tools\build-release.ps1 -Install   # build, then install silently for this user
#>
param([switch]$Install)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }
$root = Split-Path -Parent $here
Set-Location $root

$csproj = Join-Path $root 'src\Warden.App\Warden.App.csproj'
$Version = ([xml][IO.File]::ReadAllText($csproj)).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
if (-not $Version) { throw "No <Version> in $csproj" }

"== Publishing Warden $Version"
$pub = Join-Path $root 'dist\publish'
if (Test-Path $pub) { Remove-Item -Recurse -Force $pub }
dotnet publish $csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -p:DebugType=none -o $pub --nologo -v q
if ($LASTEXITCODE -ne 0) { throw "publish failed ($LASTEXITCODE)" }
foreach ($f in 'Warden.exe', 'libsodium.dll') { if (-not (Test-Path (Join-Path $pub $f))) { throw "missing $f in publish output" } }

"== Compiling installer"
$iscc = "$env:LOCALAPPDATA\Programs\InnoSetup6\ISCC.exe"
if (-not (Test-Path $iscc)) { throw "Inno Setup not found at $iscc" }
& $iscc /Q "/DAppVersion=$Version" (Join-Path $root 'installer\Warden.iss')
if ($LASTEXITCODE -ne 0) { throw "ISCC failed ($LASTEXITCODE)" }
$setup = Join-Path $root "dist\WardenSetup-$Version.exe"
"$((Get-FileHash $setup -Algorithm SHA256).Hash)  WardenSetup-$Version.exe" | Set-Content (Join-Path $root 'dist\SHA256SUMS.txt') -Encoding ASCII
"   $setup ($([math]::Round((Get-Item $setup).Length / 1MB, 1)) MB)"

if ($Install) {
    "== Installing for this user"
    $p = Start-Process $setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/TASKS=desktopicon' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "installer exit code $($p.ExitCode)" }
    "   installed to $env:LOCALAPPDATA\Programs\Warden"
}
