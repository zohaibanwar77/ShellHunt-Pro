; ShellHunt-Pro Windows installer definition for Inno Setup.
; PARITY: the installer packages the PyInstaller EXE built from the same
; shellhunt_gui.py source as the desktop GUI, so both interfaces are
; identical. AppVersion MUST match shellhunt/_version.py (CI enforces it).
; Artwork in assets/generated is produced by scripts/make_icon.py from the
; GUI brand mark before this script runs (see windows-build.yml).
#define AppName "ShellHunt Desktop"
#define AppVersion "5.4.1"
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
WizardStyle=modern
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
AppComments=Back/forward navigation (Alt+Left/Right), Ctrl+1-7 pages, Ctrl+O folder, Ctrl+Enter scan, Esc stop, Ctrl+E export, F1 help. Same GUI as source.
LicenseFile=..\LICENSE

[Files]
Source: "..\dist\ShellHunt\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
Source: "..\README.md"; DestDir: "{app}\Documentation"; Flags: ignoreversion
Source: "..\USER_GUIDE.md"; DestDir: "{app}\Documentation"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}\Documentation"; Flags: ignoreversion

[Icons]
Name: "{group}\ShellHunt Desktop"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"
Name: "{group}\Uninstall ShellHunt Desktop"; Filename: "{uninstallexe}"
Name: "{group}\ShellHunt User Guide (keyboard shortcuts)"; Filename: "{app}\Documentation\USER_GUIDE.md"
Name: "{autodesktop}\ShellHunt Desktop"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Run]
Filename: "{app}\{#AppExeName}"; Description: "Launch ShellHunt Desktop"; Flags: postinstall nowait skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\Documentation"
