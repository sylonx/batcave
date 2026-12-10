; Batcave kurulum programı (Inno Setup 6).  ISCC /DAppVersion=0.1.0 packaging\windows\batcave.iss
; Uygulama "Program Files" altına kurulur: yönetici işlemleri (UAC) yalnızca standart
; kullanıcının yazamadığı bu konumdaki exe ile yapılır.
#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

[Setup]
AppId={{6F0B5C2E-6B1F-4C55-9E7A-BA7CA7E00001}
AppName=Batcave
AppVersion={#AppVersion}
AppPublisher=Özer Işıkhan
AppPublisherURL=https://github.com/sylonx/batcave
DefaultDirName={autopf}\Batcave
DefaultGroupName=Batcave
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\..\build
OutputBaseFilename=Batcave-Setup-{#AppVersion}
SetupIconFile=..\..\build\batcave.ico
UninstallDisplayIcon={app}\Batcave.exe
LicenseFile=..\..\LICENSE
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\..\build\dist\batcave\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Batcave"; Filename: "{app}\Batcave.exe"
Name: "{autodesktop}\Batcave"; Filename: "{app}\Batcave.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Batcave.exe"; Description: "{cm:LaunchProgram,Batcave}"; Flags: nowait postinstall skipifsilent unchecked

[UninstallDelete]
Type: dirifempty; Name: "{app}"

[Messages]
turkish.UninstalledAll=Batcave kaldırıldı.%n%nFirewall'u bozmamak için Batcave'in oluşturduğu kurallar (grup "Batcave") Windows Defender Firewall'da BIRAKILDI. Kaldırmak isterseniz Windows Defender Firewall > Gelişmiş ayarlar bölümünde "Batcave" grubundaki kuralları silin.
english.UninstalledAll=Batcave was removed.%n%nTo avoid breaking your firewall, rules created by Batcave (group "Batcave") were LEFT in Windows Defender Firewall. To remove them, delete the rules in the "Batcave" group under Windows Defender Firewall > Advanced settings.
