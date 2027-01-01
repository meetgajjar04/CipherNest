; Inno Setup 6 script for the CipherNest per-user Windows installer.
; Build the PyInstaller bundle first:
;   .\.venv\Scripts\pyinstaller.exe --noconfirm --clean packaging\windows\CipherNest.spec
; Then compile this file with Inno Setup 6 (ISCC.exe packaging\windows\installer.iss).

#define MyAppName "CipherNest"
#define MyAppVersion "1.0.1"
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

; Uninstaller behavior is implemented in the [Code] section below: the uninstaller offers an
; unchecked-by-default option to delete all CipherNest data, shows a warning, and only deletes the
; data directory when the user explicitly selects that option (or passes /DELETEALLDATA in silent
; mode). Program files, shortcuts, and the autostart registry value are always removed.

[Code]
var
  DeleteAllUserData: Boolean;

const
  CIPHERNEST_DATA_DIR_ENV = 'CIPHERNEST_DATA_DIR';
  CIPHERNEST_RUN_KEY = 'Software\Microsoft\Windows\CurrentVersion\Run';
  CIPHERNEST_RUN_VALUE = 'CipherNest';

function NormalizeDir(const Dir: String): String;
begin
  Result := Trim(Dir);
  if Result <> '' then
  begin
    StringChangeEx(Result, '/', '\', True);
    Result := RemoveBackslashUnlessRoot(Result);
  end;
end;

function GetDefaultDataDir(): String;
begin
  Result := NormalizeDir(ExpandConstant('{localappdata}\CipherNest'));
end;

function GetDataDir(): String;
var
  EnvDir: String;
begin
  EnvDir := NormalizeDir(GetEnv(CIPHERNEST_DATA_DIR_ENV));
  if EnvDir <> '' then
    Result := EnvDir
  else
    Result := GetDefaultDataDir();
end;

function HasDeleteAllDataSwitch(): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/DELETEALLDATA') = 0 then
    begin
      Result := True;
      Exit;
    end;
end;

function IsSafeDataDir(const Dir: String): Boolean;
var
  U, ProfileDir: String;
begin
  Result := False;
  if Length(Dir) < 4 then Exit;
  if (Dir[2] <> ':') or (Dir[3] <> '\') then Exit;
  if not (((Dir[1] >= 'A') and (Dir[1] <= 'Z')) or ((Dir[1] >= 'a') and (Dir[1] <= 'z'))) then
    Exit;
  if (Dir[Length(Dir)] = '\') or (Dir[Length(Dir)] = ':') then Exit;
  U := Uppercase(Dir);
  ProfileDir := NormalizeDir(GetEnv('USERPROFILE'));
  if (ProfileDir <> '') and (U = Uppercase(ProfileDir)) then Exit;
  ProfileDir := NormalizeDir(GetEnv('APPDATA'));
  if (ProfileDir <> '') and (U = Uppercase(ProfileDir)) then Exit;
  if U = Uppercase(ExpandConstant('{localappdata}')) then Exit;
  if U = Uppercase(ExpandConstant('{userdocs}')) then Exit;
  if U = Uppercase(ExpandConstant('{win}')) then Exit;
  if U = Uppercase(ExpandConstant('{sys}')) then Exit;
  if U = Uppercase(ExpandConstant('{tmp}')) then Exit;
  if U = Uppercase(ExpandConstant('{commonappdata}')) then Exit;
  if U = Uppercase(ExpandConstant('{commonprograms}')) then Exit;
  if U = Uppercase(ExpandConstant('{autoprograms}')) then Exit;
  if U = Uppercase(ExpandConstant('{autodesktop}')) then Exit;
  if U = Uppercase(ExpandConstant('{userdesktop}')) then Exit;
  Result := True;
end;

function IsCipherNestDataDir(const Dir: String): Boolean;
begin
  Result := FileExists(Dir + '\vault.sqlite3')
    or FileExists(Dir + '\vault.sqlite3-wal')
    or FileExists(Dir + '\vault.sqlite3-shm')
    or FileExists(Dir + '\vault.sqlite3-journal')
    or FileExists(Dir + '\ciphernest.lock')
    or FileExists(Dir + '\.restore-journal.json')
    or DirExists(Dir + '\attachments')
    or DirExists(Dir + '\backups')
    or DirExists(Dir + '\logs');
end;

function CanAutoDeleteDataDir(const Dir: String): Boolean;
begin
  Result := False;
  if not IsSafeDataDir(Dir) then Exit;
  if CompareText(Dir, GetDefaultDataDir()) = 0 then
    Result := True
  else
    Result := IsCipherNestDataDir(Dir);
end;

function IsTempDirName(const Name: String): Boolean;
begin
  Result := (CompareText(Copy(Name, 1, 9), '.staging-') = 0)
    or (CompareText(Copy(Name, 1, 8), '.verify-') = 0)
    or (CompareText(Copy(Name, 1, 15), '.restore-stage-') = 0)
    or (CompareText(Copy(Name, 1, 16), '.restore-safety-') = 0);
end;

function IsKnownCipherNestEntry(const Name: String): Boolean;
begin
  Result := (CompareText(Name, 'vault.sqlite3') = 0)
    or (CompareText(Name, 'vault.sqlite3-wal') = 0)
    or (CompareText(Name, 'vault.sqlite3-shm') = 0)
    or (CompareText(Name, 'vault.sqlite3-journal') = 0)
    or (CompareText(Name, 'attachments') = 0)
    or (CompareText(Name, 'backups') = 0)
    or (CompareText(Name, 'logs') = 0)
    or (CompareText(Name, 'ciphernest.lock') = 0)
    or (CompareText(Name, '.restore-journal.json') = 0)
    or IsTempDirName(Name);
end;

function PathExists(const Path: String): Boolean;
begin
  Result := DirExists(Path) or FileExists(Path);
end;

function DeletePath(const Path: String): Boolean;
begin
  if DirExists(Path) then
    Result := DelTree(Path, True, True, True)
  else if FileExists(Path) then
    Result := DeleteFile(Path)
  else
    Result := True;
end;

function DirContainsOnlyKnownEntries(const Dir: String): Boolean;
var
  FindRec: TFindRec;
begin
  Result := True;
  if FindFirst(Dir + '\*', FindRec) then
  begin
    try
      repeat
        if (FindRec.Name <> '.') and (FindRec.Name <> '..') then
          if not IsKnownCipherNestEntry(FindRec.Name) then
          begin
            Result := False;
            Break;
          end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

function FindTempEntryName(const Dir: String): String;
var
  FindRec: TFindRec;
begin
  Result := '';
  if FindFirst(Dir + '\*', FindRec) then
  begin
    try
      repeat
        if IsTempDirName(FindRec.Name) then
        begin
          Result := FindRec.Name;
          Exit;
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

function HasKnownEntries(const Dir: String): Boolean;
var
  FindRec: TFindRec;
begin
  Result := False;
  if FindFirst(Dir + '\*', FindRec) then
  begin
    try
      repeat
        if IsKnownCipherNestEntry(FindRec.Name) then
        begin
          Result := True;
          Exit;
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

function DeleteKnownEntriesInDir(const Dir: String): Boolean;
var
  Name, Path: String;
begin
  Result := True;
  if not DeletePath(Dir + '\vault.sqlite3') then Result := False;
  if not DeletePath(Dir + '\vault.sqlite3-wal') then Result := False;
  if not DeletePath(Dir + '\vault.sqlite3-shm') then Result := False;
  if not DeletePath(Dir + '\vault.sqlite3-journal') then Result := False;
  if not DeletePath(Dir + '\attachments') then Result := False;
  if not DeletePath(Dir + '\backups') then Result := False;
  if not DeletePath(Dir + '\logs') then Result := False;
  if not DeletePath(Dir + '\ciphernest.lock') then Result := False;
  if not DeletePath(Dir + '\.restore-journal.json') then Result := False;

  while True do
  begin
    Name := FindTempEntryName(Dir);
    if Name = '' then Break;
    Path := Dir + '\' + Name;
    if (not DeletePath(Path)) or PathExists(Path) then
    begin
      Result := False;
      Break;
    end;
  end;

  RemoveDir(Dir);
  if HasKnownEntries(Dir) then
    Result := False;
end;

function DeleteCipherNestData(const Dir: String): Boolean;
begin
  Result := True;
  if not DirExists(Dir) then Exit;
  if CompareText(Dir, GetDefaultDataDir()) = 0 then
    Result := DelTree(Dir, True, True, True)
  else if DirContainsOnlyKnownEntries(Dir) then
    Result := DelTree(Dir, True, True, True)
  else
    Result := DeleteKnownEntriesInDir(Dir);
end;

function AskUninstallOptions(const DataDir: String; CanDeleteData: Boolean): Boolean;
var
  Form: TSetupForm;
  WarningLabel, PathLabel, InfoLabel: TNewStaticText;
  DeleteCheckBox: TNewCheckBox;
  ContinueButton, CancelButton: TNewButton;
  W: Integer;
begin
  Result := False;
  DeleteAllUserData := False;
  Form := CreateCustomForm(ScaleX(560), ScaleY(340), False, True);
  try
    Form.Caption := 'Uninstall CipherNest';

    WarningLabel := TNewStaticText.Create(Form);
    WarningLabel.Parent := Form;
    WarningLabel.AutoSize := False;
    WarningLabel.WordWrap := True;
    WarningLabel.Left := ScaleX(16);
    WarningLabel.Top := ScaleY(14);
    WarningLabel.Width := Form.ClientWidth - ScaleX(32);
    WarningLabel.Height := ScaleY(58);
    WarningLabel.Caption := 'WARNING: If you select the option below, your CipherNest vault and all other CipherNest data will be permanently deleted from this Windows user account. This cannot be undone without a separate backup and your password or recovery key.';

    DeleteCheckBox := TNewCheckBox.Create(Form);
    DeleteCheckBox.Parent := Form;
    DeleteCheckBox.Left := ScaleX(16);
    DeleteCheckBox.Top := ScaleY(82);
    DeleteCheckBox.Width := Form.ClientWidth - ScaleX(32);
    DeleteCheckBox.Height := ScaleY(24);
    DeleteCheckBox.Caption := 'Delete all CipherNest files and database (vault, attachments, backups, logs)';
    DeleteCheckBox.Checked := False;
    if not CanDeleteData then
    begin
      DeleteCheckBox.Enabled := False;
      DeleteCheckBox.Caption := 'Delete all CipherNest files and database (unavailable for this data folder)';
    end;

    PathLabel := TNewStaticText.Create(Form);
    PathLabel.Parent := Form;
    PathLabel.AutoSize := False;
    PathLabel.WordWrap := True;
    PathLabel.Left := ScaleX(16);
    PathLabel.Top := ScaleY(116);
    PathLabel.Width := Form.ClientWidth - ScaleX(32);
    PathLabel.Height := ScaleY(54);
    PathLabel.Caption := 'Data folder: ' + DataDir;

    InfoLabel := TNewStaticText.Create(Form);
    InfoLabel.Parent := Form;
    InfoLabel.AutoSize := False;
    InfoLabel.WordWrap := True;
    InfoLabel.Left := ScaleX(16);
    InfoLabel.Top := ScaleY(176);
    InfoLabel.Width := Form.ClientWidth - ScaleX(32);
    InfoLabel.Height := ScaleY(80);
    if CanDeleteData then
      InfoLabel.Caption := 'The option above deletes the encrypted vault database, attachments, automatic backups, logs, and settings in the data folder shown above. Separate backups or exports saved outside that folder are NOT deleted. Leave the box unchecked to uninstall only the program and keep your data for a future reinstall.'
    else
      InfoLabel.Caption := 'Automatic deletion is disabled because the data folder could not be verified as a safe CipherNest data folder. Uninstalling will keep your data. Delete the folder manually if you no longer need it.';

    ContinueButton := TNewButton.Create(Form);
    ContinueButton.Parent := Form;
    ContinueButton.Caption := 'Continue';
    ContinueButton.ModalResult := mrOk;
    ContinueButton.Default := True;
    ContinueButton.Top := Form.ClientHeight - ScaleY(23 + 12);
    ContinueButton.Height := ScaleY(23);

    CancelButton := TNewButton.Create(Form);
    CancelButton.Parent := Form;
    CancelButton.Caption := 'Cancel';
    CancelButton.ModalResult := mrCancel;
    CancelButton.Cancel := True;
    CancelButton.Top := Form.ClientHeight - ScaleY(23 + 12);
    CancelButton.Height := ScaleY(23);

    W := Form.CalculateButtonWidth([ContinueButton.Caption, CancelButton.Caption]);
    ContinueButton.Width := W;
    CancelButton.Width := W;
    ContinueButton.Left := Form.ClientWidth - ScaleX(16) - W - ScaleX(8) - W;
    CancelButton.Left := Form.ClientWidth - ScaleX(16) - W;

    Form.ActiveControl := ContinueButton;
    if Form.ShowModal() = mrOk then
    begin
      DeleteAllUserData := DeleteCheckBox.Checked and CanDeleteData;
      Result := True;
    end;
  finally
    Form.Free();
  end;
end;

function InitializeUninstall(): Boolean;
var
  DataDir: String;
begin
  DeleteAllUserData := False;
  if UninstallSilent() then
  begin
    DeleteAllUserData := HasDeleteAllDataSwitch();
    Result := True;
    Exit;
  end;
  DataDir := GetDataDir();
  Result := AskUninstallOptions(DataDir, CanAutoDeleteDataDir(DataDir));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
  Deleted: Boolean;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    RegDeleteValue(HKCU, CIPHERNEST_RUN_KEY, CIPHERNEST_RUN_VALUE);
    if DeleteAllUserData then
    begin
      DataDir := GetDataDir();
      if not CanAutoDeleteDataDir(DataDir) then
      begin
        if not UninstallSilent() then
          MsgBox('CipherNest did not automatically delete the data folder:' + #13#10 + DataDir + #13#10#13#10 +
            'The folder could not be verified as a safe CipherNest data folder. Delete it manually if you no longer need it.',
            mbError, MB_OK);
        Exit;
      end;
      Deleted := DeleteCipherNestData(DataDir);
      if (not Deleted) and (not UninstallSilent()) then
        MsgBox('CipherNest could not delete all data from:' + #13#10 + DataDir + #13#10#13#10 +
          'Close any running CipherNest windows, then delete that folder manually if you no longer need your vault.',
          mbError, MB_OK);
    end;
  end;
end;
