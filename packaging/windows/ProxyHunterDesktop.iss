; Inno Setup script for ProxyHunter Desktop (per-user install, no administrator rights).
; Build after scripts/build_desktop.py:  iscc /DAppVersion=0.2.0 packaging\windows\ProxyHunterDesktop.iss

#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif

[Setup]
AppId={{6C1B8E43-2D2B-4F0E-9B53-1F6E1E7A2C11}
AppName=ProxyHunter Desktop
AppVersion={#AppVersion}
AppPublisher=ProxyHunter contributors
AppPublisherURL=https://github.com/Abolfazlrwm/ProxyHunter
AppSupportURL=https://github.com/Abolfazlrwm/ProxyHunter/issues
DefaultDirName={localappdata}\Programs\ProxyHunter Desktop
DefaultGroupName=ProxyHunter Desktop
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\..\dist
OutputBaseFilename=ProxyHunterDesktop-{#AppVersion}-win64-setup
SetupIconFile=..\..\proxyhunter\desktop\resources\proxyhunter.ico
UninstallDisplayIcon={app}\ProxyHunterDesktop.exe
LicenseFile=..\..\LICENSE
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[InstallDelete]
; Upgrades: remove the previous build's bundled libraries so no stale files remain.
; User data lives in %LOCALAPPDATA%\ProxyHunter Desktop and is never touched by the installer.
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "..\..\dist\ProxyHunterDesktop\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{autoprograms}\ProxyHunter Desktop"; Filename: "{app}\ProxyHunterDesktop.exe"
Name: "{autodesktop}\ProxyHunter Desktop"; Filename: "{app}\ProxyHunterDesktop.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\ProxyHunterDesktop.exe"; Description: "Launch ProxyHunter Desktop"; Flags: nowait postinstall skipifsilent
; User data (%LOCALAPPDATA%\ProxyHunter Desktop) is intentionally kept on uninstall.
