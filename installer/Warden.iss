; Warden installer. Build with: tools\build-release.ps1
; Installs per-user into %LOCALAPPDATA%\Programs\Warden (no admin). The vault lives separately in
; %LOCALAPPDATA%\Warden and is never touched by install, upgrade or uninstall.
#define AppName "Warden"
#define AppPublisher "trn2fixer"
#define AppExe "Warden.exe"
#define AppUserModelID "trn2fixer.Warden"
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
; "-needs-dotnet" for the small build that relies on an installed .NET 8 Desktop Runtime; empty for the self-contained one.
#ifndef Suffix
  #define Suffix ""
#endif

[Setup]
AppId={{3B6F0E2A-58C4-4D19-9A7E-2C1D8F4B6E05}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
DisableDirPage=yes
DisableReadyPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=WardenSetup-{#AppVersion}{#Suffix}
SetupIconFile=..\src\Warden.App\Assets\warden.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
CloseApplications=yes
RestartApplications=no
VersionInfoVersion={#AppVersion}
VersionInfoCompany={#AppPublisher}
VersionInfoDescription={#AppName} Setup

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"

[InstallDelete]
; Remove the previous version's libraries first, so switching between the self-contained and the small
; build never leaves stale runtime files behind. The vault is in a different folder and is not touched.
Type: files; Name: "{app}\*.dll"

[Files]
; Everything the publish step produced: Warden.exe, libsodium.dll, the license notices and, in the
; self-contained build, the .NET runtime's native libraries.
Source: "..\dist\publish\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"; AppUserModelID: "{#AppUserModelID}"; Comment: "Two-factor authenticator"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; AppUserModelID: "{#AppUserModelID}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "Open {#AppName}"; Flags: nowait postinstall skipifsilent

[Code]
// Close a running Warden so its files can be replaced (it locks the vault on exit; nothing is lost).
function PrepareToInstall(var NeedsRestart: Boolean): String;
var R: Integer;
begin
  Exec('taskkill.exe', '/IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, R);
  Sleep(800);
  Exec('taskkill.exe', '/F /IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, R);
  Result := '';
end;

function InitializeUninstall(): Boolean;
var R: Integer;
begin
  Exec('taskkill.exe', '/F /IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, R);
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    MsgBox('Warden was removed. Your vault was kept in:' + #13#10 + ExpandConstant('{localappdata}\Warden') + #13#10#13#10 +
           'Reinstall Warden to open it again, or delete that folder yourself to erase it.', mbInformation, MB_OK);
end;
