; Inno Setup 6 script for the CipherNest per-user Windows installer.
; Build the PyInstaller bundle first:
;   .\.venv\Scripts\pyinstaller.exe --noconfirm --clean packaging\windows\CipherNest.spec
; Then compile this file with Inno Setup 6 (ISCC.exe packaging\windows\installer.iss).

#define MyAppName "CipherNest"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "CipherNest contributors"
#define MyAppExeName "CipherNest.exe"
#define MyAppId "{{6C3D2E9E-8E2B-4F5A-9C1D-C1F3E6A7B842}"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
VersionInfoVersion={#MyAppVersion}
VersionInfoDescription={#MyAppName} installer
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist\installer
OutputBaseFilename=CipherNest-{#MyAppVersion}-Setup
SetupIconFile=..\..\assets\branding\ciphernest.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
LicenseFile=..\..\LICENSE
MinVersion=10.0
CloseApplications=yes
RestartApplications=no
; Single-instance protection is a per-data-directory QLockFile in the application, not a
; global named mutex, so the installer relies on Restart Manager (CloseApplications) instead of
; AppMutex. This keeps multiple isolated data directories independently usable.

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "..\..\dist\CipherNest\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent

; Note: the uninstaller intentionally leaves user vault data in %LOCALAPPDATA%\CipherNest.
; Removing that folder deletes the encrypted vault without a recovery path.
