; Inno Setup script. Built by .github/workflows/release.yml:
;   iscc /DAppVersion=0.1.0 /DSourceExe=path\to\rackline.exe /DArch=x64 /DArchAllowed=x64compatible packaging\windows\rackline.iss
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef Arch
  #define Arch "x64"
#endif
#ifndef ArchAllowed
  #define ArchAllowed "x64compatible"
#endif
#ifndef SourceExe
  #define SourceExe "..\..\target\release\rackline.exe"
#endif

[Setup]
AppId={{6E0B7C51-6B54-4F0B-9B7C-2C1E5A3F7A11}
AppName=Rackline
AppVersion={#AppVersion}
AppPublisher=Rackline
AppPublisherURL=https://github.com/cosmospan/Rackline
DefaultDirName={autopf}\Rackline
DefaultGroupName=Rackline
DisableProgramGroupPage=yes
; Installs for the current user, no admin prompt.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputBaseFilename=Rackline-{#AppVersion}-windows-{#Arch}-setup
SetupIconFile=..\icons\Rackline.ico
UninstallDisplayIcon={app}\rackline.exe
LicenseFile=..\..\LICENSE
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed={#ArchAllowed}
ArchitecturesInstallIn64BitMode={#ArchAllowed}

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Rackline"; Filename: "{app}\rackline.exe"
Name: "{autodesktop}\Rackline"; Filename: "{app}\rackline.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{app}\rackline.exe"; Description: "Open Rackline"; Flags: nowait postinstall skipifsilent
