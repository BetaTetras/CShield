; Installateur Windows de CShield (Inno Setup 6.6 ou plus récent, Inno Setup 7 compris).
; Construit par packaging/windows/dist.sh à partir de dist/CShield, ou à la main : ouvrir ce fichier dans Inno Setup, Build > Compile.
;
; Installation par utilisateur, sans droits administrateur, dans %LOCALAPPDATA%\Programs\CShield UNSTABLE :
; CShield garde ses données (vaults, log, .config) à côté de l'exe, le dossier doit donc être modifiable.
; La désinstallation ne supprime que les fichiers installés : vaults, log et .config restent sur le disque.

#ifndef AppVersion
  #define AppVersion "0.4"
#endif
; STABLE et UNSTABLE ont chacune leur AppId, leur dossier et leurs raccourcis : elles s'installent côte à côte
#define Edition "UNSTABLE"
#define Root "..\.."

; Thème sombre et images PNG : il faut Inno Setup 6.6 ou plus récent
#if VER < EncodeVer(6,6,0)
  #error L'installateur de CShield demande Inno Setup 6.6 ou plus récent : https://jrsoftware.org/isdl.php
#endif

[Setup]
; AppId : ne jamais le changer, c'est lui qui relie les mises à jour à l'installation existante
; (celui de la v0.3 : elle est mise à jour dans son dossier d'origine, avec ses vaults)
AppId={{53408494-8AF7-426B-A488-A1393A3E0CF0}
AppName=CShield {#Edition}
AppVersion={#AppVersion}
AppVerName=CShield {#Edition} {#AppVersion}
AppPublisher=BetaTetras
AppPublisherURL=https://github.com/BetaTetras/CShield
AppSupportURL=https://github.com/BetaTetras/CShield/issues
DefaultDirName={autopf}\CShield {#Edition}
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
DisableDirPage=auto
LicenseFile={#Root}\..\LICENSE
OutputDir={#Root}\dist
OutputBaseFilename=CShield-{#Edition}-{#AppVersion}-WINDOWS
SetupIconFile={#Root}\src\GUI\resources\cshield.ico
UninstallDisplayIcon={app}\cshield-gui.exe
UninstallDisplayName=CShield ({#Edition})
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

[InstallDelete]
; Raccourcis de la v0.3, remplacés par "CShield UNSTABLE"
Type: files; Name: "{autoprograms}\CShield.lnk"
Type: files; Name: "{autodesktop}\CShield.lnk"

[Icons]
Name: "{autoprograms}\CShield {#Edition}"; Filename: "{app}\cshield-gui.exe"; Comment: "Password manager"
Name: "{autodesktop}\CShield {#Edition}"; Filename: "{app}\cshield-gui.exe"; Tasks: desktopicon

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

; Page de fin : ce que veut dire UNSTABLE (même explication que dans About), sauvegarde et mot de passe maître
FinishedHeadingLabel=CShield is ready
FinishedLabelNoIcons=You are using the UNSTABLE version of CShield. It does not mean you will lose your data: it means the encryption and the JSON code were written from scratch for this project, so fewer people have used and checked them than well-known libraries like OpenSSL. It passes the same tests as the STABLE version.%n%nLike any important file, keep a backup copy of your vaults.%n%nYour master password is the only key to your vaults and it cannot be recovered: keep it somewhere safe.
FinishedLabel=You are using the UNSTABLE version of CShield. It does not mean you will lose your data: it means the encryption and the JSON code were written from scratch for this project, so fewer people have used and checked them than well-known libraries like OpenSSL. It passes the same tests as the STABLE version.%n%nLike any important file, keep a backup copy of your vaults.%n%nYour master password is the only key to your vaults and it cannot be recovered: keep it somewhere safe.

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
    MsgBox('CShield {#Edition} has been removed, but your vaults were kept in:' + #13#10 + ExpandConstant('{app}\vaults') + #13#10#13#10 +
           'Delete this folder yourself if you no longer need them.', mbInformation, MB_OK);
end;
