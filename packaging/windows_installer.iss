; Script Inno Setup - fabrique SafetyChecker-Installation-<version>.exe
;
; Une seule demande d'autorisation administrateur, puis tout se fait en arrière-plan :
;   - installe Safety Checker (avec ExifTool intégré)
;   - installe 7-Zip en silencieux
;   - télécharge l'antivirus ClamAV sur le site officiel (GitHub Cisco-Talos), vérifie son
;     empreinte SHA-256, l'installe en silencieux et le configure
;   - programme la mise à jour automatique de la liste de virus (au démarrage + chaque jour)
;   - ajoute « Analyser avec Safety Checker » au clic droit pour tous les utilisateurs
;
; Prérequis : « python packaging\fetch_tools.py windows » puis PyInstaller.
;   iscc packaging\windows_installer.iss

#define AppName "Safety Checker"
#define AppVersion "1.1.0"
#define AppExe "SafetyChecker.exe"
#define MenuLabel "Analyser avec Safety Checker"
#define TaskDaily "Safety Checker\Mise a jour antivirus"
#define TaskBoot "Safety Checker\Mise a jour antivirus au demarrage"
#include "..\third_party\windows\clamav.iss"

[Setup]
AppId={{8E2B9C51-6E2F-4B7A-9C55-3A1D2E4F7B11}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Safety Checker
DefaultDirName={autopf}\Safety Checker
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=SafetyChecker-Installation-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#AppExe}
SetupIconFile=..\assets\icon.ico
ChangesAssociations=yes

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "clamav"; Description: "Installer l'antivirus gratuit ClamAV {#ClamAVVersion} (téléchargement d'environ 220 Mo, recommandé)"
Name: "sevenzip"; Description: "Installer 7-Zip, pour vérifier l'intérieur des archives 7z et RAR (recommandé)"
Name: "desktopicon"; Description: "Placer une icône Safety Checker sur le bureau"

[Files]
Source: "..\dist\SafetyChecker\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
Source: "..\third_party\windows\7zip-setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall; Tasks: sevenzip
Source: "..\third_party\windows\versions.json"; DestDir: "{app}"; DestName: "outils-externes.json"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{commondesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; clic droit sur n'importe quel fichier, pour tous les utilisateurs
Root: HKLM; Subkey: "Software\Classes\*\shell\SafetyChecker"; ValueType: string; ValueName: ""; ValueData: "{#MenuLabel}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\*\shell\SafetyChecker"; ValueType: string; ValueName: "MUIVerb"; ValueData: "{#MenuLabel}"
Root: HKLM; Subkey: "Software\Classes\*\shell\SafetyChecker"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#AppExe}"
Root: HKLM; Subkey: "Software\Classes\*\shell\SafetyChecker\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" ""%1"""
; clic droit sur un dossier
Root: HKLM; Subkey: "Software\Classes\Directory\shell\SafetyChecker"; ValueType: string; ValueName: ""; ValueData: "{#MenuLabel}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\Directory\shell\SafetyChecker"; ValueType: string; ValueName: "MUIVerb"; ValueData: "{#MenuLabel}"
Root: HKLM; Subkey: "Software\Classes\Directory\shell\SafetyChecker"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#AppExe}"
Root: HKLM; Subkey: "Software\Classes\Directory\shell\SafetyChecker\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" ""%1"""

[Run]
Filename: "{app}\{#AppExe}"; Description: "Ouvrir Safety Checker maintenant"; Flags: postinstall nowait skipifsilent

[UninstallRun]
; ClamAV et 7-Zip restent installés (ce sont des programmes utiles à part entière,
; désinstallables depuis « Paramètres > Applications ») ; seules nos tâches sont retirées.
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN ""{#TaskDaily}"""; Flags: runhidden; RunOnceId: "DelTaskDaily"
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN ""{#TaskBoot}"""; Flags: runhidden; RunOnceId: "DelTaskBoot"

[Code]
var
  DownloadPage: TDownloadWizardPage;
  ClamAVDownloaded: Boolean;

function OnDownloadProgress(const Url, FileName: String; const Progress, ProgressMax: Int64): Boolean;
begin
  Result := True;
end;

procedure InitializeWizard;
begin
  DownloadPage := CreateDownloadPage('Téléchargement de l''antivirus ClamAV',
    'Safety Checker télécharge l''antivirus gratuit ClamAV depuis son site officiel. ' +
    'Cela peut prendre quelques minutes.', @OnDownloadProgress);
end;

{ Téléchargement avant l'installation, avec vérification de l'empreinte SHA-256 }
function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = wpReady) and WizardIsTaskSelected('clamav') then begin
    DownloadPage.Clear;
    DownloadPage.Add('{#ClamAVUrl}', 'clamav.msi', '{#ClamAVSha256}');
    DownloadPage.Show;
    try
      try
        DownloadPage.Download;
        ClamAVDownloaded := True;
      except
        ClamAVDownloaded := False;
        if not DownloadPage.AbortedByUser then
          SuppressibleMsgBox('L''antivirus ClamAV n''a pas pu être téléchargé (pas de connexion ' +
            'Internet ?). Safety Checker sera installé quand même et utilisera les autres ' +
            'protections. Vous pourrez relancer cette installation plus tard pour ajouter ClamAV.',
            mbInformation, MB_OK, IDOK);
      end;
    finally
      DownloadPage.Hide;
    end;
  end;
end;

procedure SetStatus(const Text: String);
begin
  WizardForm.StatusLabel.Caption := Text;
  WizardForm.Refresh;
end;

function RunHidden(const FileName, Params: String): Integer;
var
  Code: Integer;
begin
  if not Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Code := -1;
  Result := Code;
end;

{ Active freshclam.conf à partir de l'exemple fourni (ligne « Example » mise en commentaire) }
procedure ConfigureClamAV(const Dir: String);
var
  Lines: TArrayOfString;
  I: Integer;
begin
  ForceDirectories(Dir + '\database');
  if FileExists(Dir + '\freshclam.conf') then
    Exit;
  if LoadStringsFromFile(Dir + '\conf_examples\freshclam.conf.sample', Lines) then begin
    for I := 0 to GetArrayLength(Lines) - 1 do
      if Copy(Trim(Lines[I]), 1, 7) = 'Example' then
        Lines[I] := '#' + Lines[I];
    SaveStringsToFile(Dir + '\freshclam.conf', Lines, False);
  end;
end;

procedure ScheduleUpdates(const FreshClam: String);
var
  Tr: String;
begin
  Tr := ' /TR "\"' + FreshClam + '\""';
  RunHidden('schtasks.exe', '/Create /F /RU SYSTEM /SC DAILY /ST 11:00 /TN "{#TaskDaily}"' + Tr);
  RunHidden('schtasks.exe', '/Create /F /RU SYSTEM /SC ONSTART /DELAY 0005:00 /TN "{#TaskBoot}"' + Tr);
  { premier téléchargement de la liste de virus tout de suite, en arrière-plan }
  RunHidden('schtasks.exe', '/Run /TN "{#TaskDaily}"');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ClamDir: String;
begin
  if CurStep <> ssPostInstall then
    Exit;

  if WizardIsTaskSelected('sevenzip') then begin
    SetStatus('Installation de 7-Zip...');
    RunHidden(ExpandConstant('{tmp}\7zip-setup.exe'), '/S');
  end;

  if WizardIsTaskSelected('clamav') and ClamAVDownloaded then begin
    SetStatus('Installation de l''antivirus ClamAV...');
    RunHidden(ExpandConstant('{sys}\msiexec.exe'),
      '/i "' + ExpandConstant('{tmp}\clamav.msi') + '" /qn /norestart');
    ClamDir := ExpandConstant('{commonpf64}\ClamAV');
    if FileExists(ClamDir + '\freshclam.exe') then begin
      SetStatus('Configuration de la mise à jour automatique de la liste de virus...');
      ConfigureClamAV(ClamDir);
      ScheduleUpdates(ClamDir + '\freshclam.exe');
    end;
  end;
end;
