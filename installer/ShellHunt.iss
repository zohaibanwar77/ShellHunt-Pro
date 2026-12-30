; ShellHunt-Pro Windows installer definition for Inno Setup.
; PARITY: the installer packages the PyInstaller EXE built from the same
; shellhunt_gui.py source as the desktop GUI, so both interfaces are
; identical. AppVersion MUST match shellhunt/_version.py (CI enforces it).
; Artwork in assets/generated is produced by scripts/make_icon.py from the
; GUI brand mark before this script runs (see windows-build.yml).
#define AppName "ShellHunt Desktop"
#define AppVersion "5.7.3"
#define AppPublisher "Zohaib Anwar"
#define AppExeName "ShellHunt.exe"

[Setup]
AppId={{A2D52E53-BA3D-4B47-AC1E-6F6E0E9D31A7}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={localappdata}\Programs\ShellHunt Desktop
DefaultGroupName={#AppName}
UninstallDisplayIcon={app}\{#AppExeName}
OutputDir=..\dist\installer
OutputBaseFilename=ShellHunt-Setup-{#AppVersion}-Windows-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern dynamic
WizardSizePercent=110
SetupIconFile=..\assets\generated\shellhunt.ico
WizardImageFile=..\assets\generated\wizard.bmp
WizardSmallImageFile=..\assets\generated\wizard-small.bmp
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
CloseApplications=yes
RestartApplications=no
UsePreviousAppDir=yes
UsePreviousGroup=yes
UsePreviousTasks=yes
UninstallDisplayName={#AppName} {#AppVersion}
AppPublisherURL=https://github.com/zohaibanwar77/ShellHunt-Pro
AppSupportURL=https://github.com/zohaibanwar77/ShellHunt-Pro/issues
AppUpdatesURL=https://github.com/zohaibanwar77/ShellHunt-Pro/releases
VersionInfoVersion={#AppVersion}.0
VersionInfoCompany={#AppPublisher}
VersionInfoDescription=ShellHunt Desktop defensive web shell scanner
AppComments=Ctrl+K command palette, drag & drop scanning, recent folders/scans, dark/light themes, code preview, right-click finding actions, welcome tour, auto-update check, Explorer context-menu scan. Same GUI as source.
LicenseFile=..\LICENSE

[Files]
Source: "..\dist\ShellHunt\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
Source: "..\README.md"; DestDir: "{app}\Documentation"; Flags: ignoreversion
Source: "..\USER_GUIDE.md"; DestDir: "{app}\Documentation"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}\Documentation"; Flags: ignoreversion

[Icons]
Name: "{group}\ShellHunt Desktop"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; Tasks: startmenuicon
Name: "{group}\Check for ShellHunt updates"; Filename: "{app}\{#AppExeName}"; Parameters: "--check-updates"; WorkingDir: "{app}"; Tasks: startmenuicon
Name: "{group}\Uninstall ShellHunt Desktop"; Filename: "{uninstallexe}"; Tasks: startmenuicon
Name: "{group}\ShellHunt User Guide (keyboard shortcuts)"; Filename: "{app}\Documentation\USER_GUIDE.md"; Tasks: startmenuicon
Name: "{autodesktop}\ShellHunt Desktop"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"
Name: "startmenuicon"; Description: "Create Start Menu shortcuts (app, update check, user guide)"; GroupDescription: "Additional shortcuts:"
Name: "contextmenu"; Description: "Add 'Scan with ShellHunt' to the folder right-click menu"; GroupDescription: "Windows Explorer integration:"
Name: "fileassoc"; Description: "Offer ShellHunt in 'Open with' for script files (.php, .asp, .jsp, .js, .py, .rb, .go, .ps1)"; GroupDescription: "Windows Explorer integration:"; Flags: unchecked

[Registry]
; Folder right-click: scan this folder (GUI receives the path argument).
Root: HKCU; Subkey: "Software\Classes\Directory\shell\ShellHuntScan"; ValueType: string; ValueName: ""; ValueData: "Scan with ShellHunt"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\ShellHuntScan"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#AppExeName},0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\ShellHuntScan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExeName}"" ""%1"" --scan"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\ShellHuntScan"; ValueType: string; ValueName: ""; ValueData: "Scan this folder with ShellHunt"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\ShellHuntScan"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#AppExeName},0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\ShellHuntScan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExeName}"" ""%V"" --scan"; Flags: uninsdeletekey; Tasks: contextmenu
; Script files: appear in "Open with" (never steals the default handler);
; opening a script scans its containing folder.
Root: HKCU; Subkey: "Software\Classes\ShellHunt.ScriptFile"; ValueType: string; ValueName: ""; ValueData: "Script file (scan folder with ShellHunt)"; Flags: uninsdeletekey; Tasks: fileassoc
Root: HKCU; Subkey: "Software\Classes\ShellHunt.ScriptFile\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#AppExeName},0"; Flags: uninsdeletekey; Tasks: fileassoc
Root: HKCU; Subkey: "Software\Classes\ShellHunt.ScriptFile\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExeName}"" ""%1"" --scan"; Flags: uninsdeletekey; Tasks: fileassoc
Root: HKCU; Subkey: "Software\Classes\.php\OpenWithProgids"; ValueType: string; ValueName: "ShellHunt.ScriptFile"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc
Root: HKCU; Subkey: "Software\Classes\.asp\OpenWithProgids"; ValueType: string; ValueName: "ShellHunt.ScriptFile"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc
Root: HKCU; Subkey: "Software\Classes\.aspx\OpenWithProgids"; ValueType: string; ValueName: "ShellHunt.ScriptFile"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc
Root: HKCU; Subkey: "Software\Classes\.jsp\OpenWithProgids"; ValueType: string; ValueName: "ShellHunt.ScriptFile"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc
Root: HKCU; Subkey: "Software\Classes\.js\OpenWithProgids"; ValueType: string; ValueName: "ShellHunt.ScriptFile"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc
Root: HKCU; Subkey: "Software\Classes\.py\OpenWithProgids"; ValueType: string; ValueName: "ShellHunt.ScriptFile"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc
Root: HKCU; Subkey: "Software\Classes\.rb\OpenWithProgids"; ValueType: string; ValueName: "ShellHunt.ScriptFile"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc
Root: HKCU; Subkey: "Software\Classes\.go\OpenWithProgids"; ValueType: string; ValueName: "ShellHunt.ScriptFile"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc
Root: HKCU; Subkey: "Software\Classes\.ps1\OpenWithProgids"; ValueType: string; ValueName: "ShellHunt.ScriptFile"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc

[Run]
Filename: "{app}\{#AppExeName}"; Description: "Launch ShellHunt Desktop"; Flags: postinstall nowait skipifsilent
Filename: "{app}\{#AppExeName}"; Parameters: "--check-updates"; Description: "Check for updates now (auto-update offer)"; Flags: postinstall nowait skipifsilent unchecked

[Code]
{ Settings parity with shellhunt/preferences.py: settings live in
  %USERPROFILE%\.shellhunt\settings.json. On uninstall they are backed up
  to Documents\ShellHunt-Settings-Backup.json; on install a previous
  backup is restored when no settings exist yet. }
function SettingsFile: String;
begin
  Result := ExpandConstant('{%USERPROFILE}\.shellhunt\settings.json');
end;

function SettingsBackup: String;
begin
  Result := ExpandConstant('{userdocs}\ShellHunt-Settings-Backup.json');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    { Settings restore is best-effort: it must never abort the install. }
    try
      if (not FileExists(SettingsFile)) and FileExists(SettingsBackup) then
      begin
        ForceDirectories(ExpandConstant('{%USERPROFILE}\.shellhunt'));
        FileCopy(SettingsBackup, SettingsFile, False);
      end;
    except
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    { Settings backup is best-effort: it must never abort the uninstall. }
    try
      if FileExists(SettingsFile) then
        FileCopy(SettingsFile, SettingsBackup, False);
    except
    end;
  end;
end;

[UninstallDelete]
Type: filesandordirs; Name: "{app}\Documentation"
