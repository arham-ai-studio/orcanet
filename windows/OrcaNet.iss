; OrcaNet Windows installer (Inno Setup 6)
; Build: ISCC.exe windows\OrcaNet.iss   (repo root se)
; Input : ..\dist\OrcaNet.exe  (PyInstaller output)
; Output: ..\dist\OrcaNet-Setup.exe
; Single install: AppId hamesha yehi rakho - nayi version purani par upgrade hogi,
; dusri copy nahi banegi. AppId kabhi change na karo.

#ifndef AppVersion
  #define AppVersion "2.0"
#endif
#define AppName "Orca Net"
#define AppPublisher "Arham"
#define AppExeName "OrcaNet.exe"

[Setup]
AppId={{8F3A2C41-6B7D-4E9A-A1C5-2D4F6B8E0A13}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
DisableDirPage=auto
UsePreviousAppDir=yes
DirExistsWarning=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=OrcaNet-Setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
UninstallDisplayName={#AppName}
SetupIconFile=orcanet.ico
UninstallDisplayIcon={app}\orcanet.ico
VersionInfoVersion={#AppVersion}.0
VersionInfoCompany={#AppPublisher}
VersionInfoDescription={#AppName} Setup
VersionInfoProductName={#AppName}
VersionInfoProductVersion={#AppVersion}.0

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"
Name: "autostart"; Description: "Start Orca Net with Windows (runs in the system tray)"; GroupDescription: "Startup:"

[Files]
Source: "..\dist\{#AppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "orcanet.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"; IconFilename: "{app}\orcanet.ico"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; IconFilename: "{app}\orcanet.ico"; Tasks: desktopicon

[Registry]
; Autostart: current user Run key (app ke apne "Start with Windows" jaisa hi).
; Uninstall par value khud hat jati hai.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Orca Net"; ValueData: """{app}\{#AppExeName}"""; Flags: uninsdeletevalue; Tasks: autostart
; Purana duplicate autostart ("OrcaNet") hatao — naam sirf "Orca Net"
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "OrcaNet"; Flags: deletevalue

[Run]
Filename: "{app}\{#AppExeName}"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent

[Code]
// Dobara install (Boss order): pehle chalti OrcaNet band karo, phir purani
// install folder ki saari files saaf karo, taake purani/gandi files na rahen.
// %APPDATA%\OrcaNet data NAHI chhuta: wahi device entry reuse hoti hai,
// duplicate device nahi banta.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  // Chalti hui OrcaNet (tray wali bhi) band karo, warna file lock hogi
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM OrcaNet.exe /F', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(800); // process band + single-instance mutex release ka waqt
  // Purane tunnel services hatao: "Tunnel already installed and running"
  // popup aur duplicate adapter (duplicate naam) dobara na aye. Naam sirf
  // "Orca Net" rahega, app Connect par fresh tunnel banayegi.
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop "WireGuardTunnel$OrcaNet"', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete "WireGuardTunnel$OrcaNet"', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop "WireGuardTunnel$Orca Net"', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete "WireGuardTunnel$Orca Net"', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(500);
  // Sirf tab saaf karo jab ye waqai purani OrcaNet install folder ho,
  // taake galti se kisi aur folder ki files na uren.
  if FileExists(ExpandConstant('{app}\OrcaNet.exe')) then
    DelTree(ExpandConstant('{app}'), False, True, True);
end;

// Note: uninstall sirf program hatata hai. Account/device data
// %APPDATA%\OrcaNet me rehta hai taake reinstall par wahi device
// entry reuse ho (duplicate na bane). Pura saaf karna ho to wo
// folder haath se delete karo.
