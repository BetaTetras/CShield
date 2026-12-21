; Installateur Windows de CShield (Inno Setup 6.6 ou plus récent, Inno Setup 7 compris).
; Construit par packaging/windows/dist.sh à partir de dist/CShield, ou à la main : ouvrir ce fichier dans Inno Setup, Build > Compile.
;
; Installation par utilisateur, sans droits administrateur, dans %LOCALAPPDATA%\Programs\CShield :
; CShield garde ses données (vaults, log, .config) à côté de l'exe, le dossier doit donc être modifiable.
; La désinstallation ne supprime que les fichiers installés : vaults, log et .config restent sur le disque.

#ifndef AppVersion
  #define AppVersion "0.3"
#endif
#define Root "..\.."

; Thème sombre et images PNG : il faut Inno Setup 6.6 ou plus récent
#if VER < EncodeVer(6,6,0)
  #error L'installateur de CShield demande Inno Setup 6.6 ou plus récent : https://jrsoftware.org/isdl.php
#endif

[Setup]
; AppId : ne jamais le changer, c'est lui qui relie les mises à jour à l'installation existante
AppId={{53408494-8AF7-426B-A488-A1393A3E0CF0}
AppName=CShield
AppVersion={#AppVersion}
AppVerName=CShield {#AppVersion}
AppPublisher=BetaTetras
AppPublisherURL=https://github.com/BetaTetras/CShield
AppSupportURL=https://github.com/BetaTetras/CShield/issues
DefaultDirName={autopf}\CShield
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
DisableDirPage=auto
LicenseFile={#Root}\..\LICENSE
OutputDir={#Root}\dist
OutputBaseFilename=CShield-{#AppVersion}-setup
SetupIconFile={#Root}\src\GUI\resources\cshield.ico
UninstallDisplayIcon={app}\cshield-gui.exe
UninstallDisplayName=CShield (UNSTABLE)
Compression=lzma2/max
SolidCompression=yes
; Aux couleurs du GUI : sombre, page d'accueil avec la grande image (images/wizard.svg), logo en haut à droite
WizardStyle=modern dark
DisableWelcomePage=no
WizardImageFile=images\wizard-*.png
WizardSmallImageFile=images\small-*.png
VersionInfoDescription=CShield Setup
VersionInfoCompany=BetaTetras
VersionInfoProductName=CShield
VersionInfoVersion={#AppVersion}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes
CloseApplications=yes

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "Add the ""cshield"" command (command-line version) to PATH"; GroupDescription: "Command line:"; Flags: unchecked

[Files]
Source: "{#Root}\dist\CShield\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\CShield"; Filename: "{app}\cshield-gui.exe"; Comment: "Password manager"
Name: "{autodesktop}\CShield"; Filename: "{app}\cshield-gui.exe"; Tasks: desktopicon

[Registry]
; PATH de l'utilisateur (pas celui du système : pas besoin de droits administrateur)
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; \
    Tasks: addtopath; Check: NotInPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\cshield-gui.exe"; Description: "Open CShield now"; Flags: nowait postinstall skipifsilent

[Messages]
; Textes des pages (en anglais, comme le GUI)
WelcomeLabel1=Welcome to CShield
; Setup ajoute lui-même "Click Next to continue, or Cancel to exit Setup." à la fin
WelcomeLabel2=CShield is a lightweight password manager written entirely in C, down to its own AES-256-GCM encryption and JSON parser. Use it as a desktop app or from the command line.%n%nYour vaults are encrypted and never leave this computer. CShield is free and open source (MIT license), made by BetaTetras.%n%nThis wizard will install CShield v{#AppVersion} (UNSTABLE version, beta). It only takes a few seconds.

; Page de licence : un résumé en clair au-dessus du texte complet (MIT)
LicenseLabel3=In short: CShield is open source under the MIT license. You can use, copy, modify and share it freely, as long as the copyright notice and the license text stay with it. It comes with no warranty.%n%nThis summary does not replace the license: the full text below is what applies. You must accept it to continue.

; Page de fin : c'est la version UNSTABLE, il faut le dire clairement
FinishedHeadingLabel=CShield is ready
FinishedLabelNoIcons=WARNING: this is the UNSTABLE version of CShield, still in beta. It runs on CShield's own AES-256-GCM and JSON code, which has not been independently audited, and it may still change or break.%n%nKeep a backup copy of your vaults, and do not rely on it alone for passwords you cannot afford to lose.%n%nYour master password is the only key to your vaults and it cannot be recovered: keep it somewhere safe.
FinishedLabel=WARNING: this is the UNSTABLE version of CShield, still in beta. It runs on CShield's own AES-256-GCM and JSON code, which has not been independently audited, and it may still change or break.%n%nKeep a backup copy of your vaults, and do not rely on it alone for passwords you cannot afford to lose.%n%nYour master password is the only key to your vaults and it cannot be recovered: keep it somewhere safe.

[Code]
const
  EnvKey = 'Environment';

// [Registry] : n'ajoute le dossier au PATH de l'utilisateur que s'il n'y est pas déjà (entrée entière, sans tenir compte de la casse)
function NotInPath(Dir: string): Boolean;
var
  Path: string;
begin
  if not RegQueryStringValue(HKCU, EnvKey, 'Path', Path) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Path) + ';') = 0;
end;

// Désinstallation : retire le dossier du PATH de l'utilisateur, avec ou sans '\' final. Les autres entrées ne bougent pas.
procedure RemoveFromPath(Dir: string);
var
  OldPath, NewPath, Item: string;
  P: Integer;
  Found: Boolean;
begin
  if not RegQueryStringValue(HKCU, EnvKey, 'Path', OldPath) then
    exit;
  NewPath := '';
  Found := False;
  OldPath := OldPath + ';';
  while OldPath <> '' do
  begin
    P := Pos(';', OldPath);
    Item := Copy(OldPath, 1, P - 1);
    Delete(OldPath, 1, P);
    if CompareText(RemoveBackslashUnlessRoot(Item), RemoveBackslashUnlessRoot(Dir)) = 0 then
      Found := True
    else if Item <> '' then
    begin
      if NewPath <> '' then
        NewPath := NewPath + ';';
      NewPath := NewPath + Item;
    end;
  end;
  if Found then
    RegWriteExpandStringValue(HKCU, EnvKey, 'Path', NewPath);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  // 1. Pendant la désinstallation : l'entrée du PATH (ajoutée par la tâche "addtopath")
  if CurUninstallStep = usUninstall then
    RemoveFromPath(ExpandConstant('{app}'));

  // 2. À la fin : les vaults ne sont jamais supprimés, on le rappelle
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) and DirExists(ExpandConstant('{app}\vaults')) then
    MsgBox('CShield has been removed, but your vaults were kept in:' + #13#10 + ExpandConstant('{app}\vaults') + #13#10#13#10 +
           'Delete this folder yourself if you no longer need them.', mbInformation, MB_OK);
end;
