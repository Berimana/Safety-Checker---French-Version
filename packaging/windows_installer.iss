; Script Inno Setup - fabrique SafetyChecker-Installation-<version>.exe
; Installe pour l'utilisateur actuel seulement (aucun mot de passe administrateur)
; et ajoute « Analyser avec Safety Checker » au menu du clic droit.
;   iscc packaging\windows_installer.iss

#define AppName "Safety Checker"
#define AppVersion "1.0.0"
#define AppExe "SafetyChecker.exe"
#define MenuLabel "Analyser avec Safety Checker"

[Setup]
AppId={{8E2B9C51-6E2F-4B7A-9C55-3A1D2E4F7B11}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Safety Checker
DefaultDirName={localappdata}\Programs\Safety Checker
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=SafetyChecker-Installation-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#AppExe}
ChangesAssociations=yes

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "Placer une icône Safety Checker sur le bureau"

[Files]
Source: "..\dist\SafetyChecker\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{userprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{userdesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; clic droit sur n'importe quel fichier
Root: HKCU; Subkey: "Software\Classes\*\shell\SafetyChecker"; ValueType: string; ValueName: ""; ValueData: "{#MenuLabel}"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\*\shell\SafetyChecker"; ValueType: string; ValueName: "MUIVerb"; ValueData: "{#MenuLabel}"
Root: HKCU; Subkey: "Software\Classes\*\shell\SafetyChecker"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#AppExe}"
Root: HKCU; Subkey: "Software\Classes\*\shell\SafetyChecker\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" ""%1"""
; clic droit sur un dossier
Root: HKCU; Subkey: "Software\Classes\Directory\shell\SafetyChecker"; ValueType: string; ValueName: ""; ValueData: "{#MenuLabel}"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Directory\shell\SafetyChecker"; ValueType: string; ValueName: "MUIVerb"; ValueData: "{#MenuLabel}"
Root: HKCU; Subkey: "Software\Classes\Directory\shell\SafetyChecker"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#AppExe}"
Root: HKCU; Subkey: "Software\Classes\Directory\shell\SafetyChecker\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" ""%1"""

[Run]
Filename: "{app}\{#AppExe}"; Description: "Ouvrir Safety Checker maintenant"; Flags: postinstall nowait skipifsilent
