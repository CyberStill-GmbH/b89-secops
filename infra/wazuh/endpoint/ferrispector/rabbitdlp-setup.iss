; RabbitDLP para Windows. Dos modos de compilación:
;   - Instalador único (docs/33): /DPayloadX64Path, /DPayloadX64Sha256, /DPayloadArm64Path y
;     /DPayloadArm64Sha256. Un solo ejecutable para x64 y ARM64; al instalar se extrae solo la
;     carga útil nativa y el instalador PowerShell vuelve a comprobar arquitectura y SHA-256.
;   - Por arquitectura (compatibilidad): /DArchitecture=x64|arm64, /DPayloadPath, /DPayloadSha256.
; La autorización de un solo uso de la descarga de un clic viaja en el nombre del archivo
; (RabbitDLP-Setup_<servidor>[~puerto]_<64 hex>.exe): el binario firmado no cambia.
#ifndef AppVersion
  #define AppVersion "1.5.0"
#endif
#ifdef PayloadX64Path
  #define Universal
  #ifndef PayloadX64Sha256
    #error PayloadX64Sha256 must contain the verified SHA-256 of the x64 payload ZIP.
  #endif
  #ifndef PayloadArm64Path
    #error PayloadArm64Path must identify the ARM64 payload ZIP.
  #endif
  #ifndef PayloadArm64Sha256
    #error PayloadArm64Sha256 must contain the verified SHA-256 of the ARM64 payload ZIP.
  #endif
  #define PayloadX64Name ExtractFileName(PayloadX64Path)
  #define PayloadArm64Name ExtractFileName(PayloadArm64Path)
  #define Architecture "universal"
  ; Windows 11 ARM64 también es x64compatible; Windows 10 ARM64 entra por arm64.
  #define AllowedArchitectures "x64compatible or arm64"
  #define InstallArchitecture "x64compatible or arm64"
#else
  #ifndef Architecture
    #define Architecture "x64"
  #endif
  #ifndef PayloadPath
    #error PayloadPath must identify the built Windows payload ZIP.
  #endif
  #ifndef PayloadSha256
    #error PayloadSha256 must contain the verified SHA-256 of the payload ZIP.
  #endif
  #define PayloadName ExtractFileName(PayloadPath)
  #if Architecture == "x64"
    #define AllowedArchitectures "x64os"
    #define InstallArchitecture "x64os"
  #elif Architecture == "arm64"
    #define AllowedArchitectures "arm64"
    #define InstallArchitecture "arm64"
  #else
    #error Architecture must be x64 or arm64.
  #endif
#endif
; Solo para capturas del diseño (nunca en una release): admite el Wine de 32 bits de la imagen.
#ifdef UiPreview
  #undef AllowedArchitectures
  #undef InstallArchitecture
  #define AllowedArchitectures "x86compatible or x64compatible or arm64"
  #define InstallArchitecture "x64compatible or arm64"
#endif
#ifndef OutputDirectory
  #define OutputDirectory "..\..\..\..\dist\rabbitdlp"
#endif

#define ProductName "RabbitDLP"
#define PublisherName "B89"

[Setup]
AppId={{751C9C57-DA3F-4ED9-8EBE-52A8CB170158}
AppName={#ProductName}
AppVersion={#AppVersion}
AppPublisher={#PublisherName}
DefaultDirName={autopf}\B89\RabbitDLP
DefaultGroupName=RabbitDLP
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed={#AllowedArchitectures}
ArchitecturesInstallIn64BitMode={#InstallArchitecture}
; Identidad B89 (docs/33): tema oscuro nativo, ilustración y marca en cada escala de DPI
; (branding/make-installer-art.py) y la bienvenida como página del clic.
WizardStyle=modern dark
WizardImageFile=branding\rabbitdlp-wizard-100.png,branding\rabbitdlp-wizard-125.png,branding\rabbitdlp-wizard-150.png,branding\rabbitdlp-wizard-175.png,branding\rabbitdlp-wizard-200.png
WizardSmallImageFile=branding\rabbitdlp-wizard-small-100.png,branding\rabbitdlp-wizard-small-125.png,branding\rabbitdlp-wizard-small-150.png,branding\rabbitdlp-wizard-small-175.png,branding\rabbitdlp-wizard-small-200.png
WizardImageStretch=no
DisableWelcomePage=no
DisableReadyMemo=no
SetupIconFile=branding\rabbitdlp.ico
AppVerName=RabbitDLP {#AppVersion}
UninstallDisplayName=RabbitDLP
UninstallDisplayIcon={app}\rabbitdlp.ico
UninstallLogging=yes
; ultra64 needs about 1 GB for the match finder and ISCC (32-bit, under Wine in the API image)
; aborts with «Out of memory». max keeps the installer within a few percent of the size.
Compression=lzma2/max
SolidCompression=yes
OutputDir={#OutputDirectory}
OutputBaseFilename=RabbitDLP-Setup-Windows-{#Architecture}-{#AppVersion}
; Firma Authenticode opcional del instalador y su desinstalador (docs/33): el constructor define
; SignToolCommand con una herramienta de firma configurada como «rabbitdlp» en ISCC (/S).
#ifdef SignToolCommand
SignTool=rabbitdlp
SignedUninstaller=yes
#endif
VersionInfoCompany={#PublisherName}
VersionInfoDescription=Instalador de RabbitDLP para Windows
VersionInfoProductName={#ProductName}
VersionInfoProductVersion={#AppVersion}
VersionInfoTextVersion={#AppVersion}
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Messages]
SetupWindowTitle=RabbitDLP · B89
UninstallAppFullTitle=Desinstalar RabbitDLP
WelcomeLabel1=Protege este equipo con RabbitDLP
FinishedHeadingLabel=RabbitDLP está protegiendo este equipo
FinishedLabelNoIcons=RabbitDLP quedó instalado y conectado a B89.
ClickFinish=Pulsa Finalizar para cerrar.
WizardInstalling=Instalando RabbitDLP
InstallingLabel=RabbitDLP se está instalando y conectando con B89. No apagues el equipo.
WizardReady=Todo listo
ReadyLabel1=RabbitDLP se instalará con estos datos.
ReadyLabel2a=Pulsa Instalar para continuar.
ConfirmUninstall=El código es válido. ¿Quitar RabbitDLP y su agente Wazuh de este equipo?%n%nLos archivos en cuarentena se conservan.
UninstallStatusLabel=Quitando RabbitDLP de este equipo…
UninstalledAll=RabbitDLP y el agente Wazuh se quitaron de este equipo. La consola B89 registró la desinstalación autorizada.

[Files]
#ifdef Universal
Source: "{#PayloadX64Path}"; DestDir: "{tmp}"; Flags: dontcopy noencryption
Source: "{#PayloadArm64Path}"; DestDir: "{tmp}"; Flags: dontcopy noencryption
#else
Source: "{#PayloadPath}"; DestDir: "{tmp}"; Flags: dontcopy noencryption
#endif
; Instalación atómica (docs/33): el instalador corre desde {tmp} en PrepareToInstall, antes de
; copiar nada; si falla, Setup aborta sin archivos ni desinstalador y el script ya revirtió el equipo.
Source: "install-windows-endpoint.ps1"; DestDir: "{tmp}"; Flags: dontcopy
#ifdef WazuhMsiPath
; Agente Wazuh oficial (firma de Wazuh, Inc. y SHA-256 fijado al compilar): la instalación no
; depende de llegar a packages.wazuh.com.
Source: "{#WazuhMsiPath}"; DestDir: "{tmp}"; Flags: dontcopy noencryption
#endif
Source: "rabbitdlp-package-contract.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "install-windows-endpoint.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "rabbitdlp-package-contract.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "branding\rabbitdlp.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "branding\rabbitdlp.png"; DestDir: "{app}"; Flags: ignoreversion
Source: "remove-windows-endpoint.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "diagnose-windows-endpoint.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "branding\rabbitdlp-diagnostic-header.png"; DestDir: "{app}"; Flags: ignoreversion
Source: "README-Windows.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Abrir DLP de endpoints"; Filename: "{code:GetDlpControlPlaneUrl}"; IconFilename: "{app}\rabbitdlp.ico"
Name: "{group}\Diagnosticar RabbitDLP"; Filename: "{sysnative}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoLogo -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\diagnose-windows-endpoint.ps1"" -Gui"; IconFilename: "{app}\rabbitdlp.ico"
Name: "{group}\Desinstalar RabbitDLP"; Filename: "{uninstallexe}"; IconFilename: "{app}\rabbitdlp.ico"

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""{app}\remove-windows-endpoint.ps1"""; Flags: runhidden waituntilterminated; RunOnceId: "RabbitDLP.RemoveEndpoint"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\releases"

[Code]
const
  WAIT_OBJECT_0 = 0;
  WAIT_TIMEOUT = $00000102;
  SEE_MASK_NOCLOSEPROCESS = $00000040;

type
  TShellExecuteInfo = record
    cbSize: DWORD;
    fMask: Cardinal;
    Wnd: HWND;
    lpVerb: string;
    lpFile: string;
    lpParameters: string;
    lpDirectory: string;
    nShow: Integer;
    hInstApp: THandle;
    lpIDList: DWORD;
    lpClass: string;
    hkeyClass: THandle;
    dwHotKey: DWORD;
    hMonitor: DWORD;
    hProcess: THandle;
  end;

function ShellExecuteEx(var ExecuteInfo: TShellExecuteInfo): BOOL;
  external 'ShellExecuteExW@shell32.dll stdcall';
function WaitForSingleObject(Handle: THandle; Milliseconds: Cardinal): Cardinal;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function GetExitCodeProcess(Process: THandle; var ExitCode: Cardinal): BOOL;
  external 'GetExitCodeProcess@kernel32.dll stdcall';
function CloseHandle(Handle: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

var
  ConnectNote: TNewStaticText;
  ConnectChips: TNewStaticText;
  AliasLabel: TNewStaticText;
  AliasEdit: TNewEdit;
  WazuhPage: TInputQueryWizardPage;
  WazuhCredentialsPage: TInputQueryWizardPage;
  DlpPage: TInputQueryWizardPage;
  WatchPage: TWizardPage;
  ScopeVolumes: TNewRadioButton;
  ScopeFolders: TNewRadioButton;
  WatchRoots: TNewListBox;
  WatchRootNote: TNewStaticText;
  AddWatchRootButton: TNewButton;
  RemoveWatchRootButton: TNewButton;
  Provisioned: Boolean;
  ProvisionedUrl: String;
  ProvisionedToken: String;
  KeepScope: Boolean;
  LastInstallError: String;
  QueuePage: TOutputProgressWizardPage;
  QueueList: TNewListBox;
  QueueTitles: array[1..7] of String;
  LastQueueStep: Integer;
  SetupProcessRunning: Boolean;
  WazuhAlreadyInstalled: Boolean;
  WazuhAlreadyEnrolled: Boolean;
  ExistingDlpEnrollment: Boolean;
  ExistingDlpUrl: String;
  SetupSettingsPath: String;
  SetupProgressPath: String;
  SetupErrorPath: String;
  PayloadFilePath: String;

function JsonEscape(const Value: String): String;
var
  I: Integer;
  C: Char;
begin
  Result := '';
  for I := 1 to Length(Value) do begin
    C := Value[I];
    if C = '"' then Result := Result + '\"'
    else if C = '\' then Result := Result + '\\'
    else if C = #13 then Result := Result + '\r'
    else if C = #10 then Result := Result + '\n'
    else if C = #9 then Result := Result + '\t'
    else Result := Result + C;
  end;
end;

function JsonArray(const Values: TStrings): String;
var
  I: Integer;
begin
  Result := '[';
  for I := 0 to Values.Count - 1 do begin
    if I > 0 then Result := Result + ',';
    Result := Result + '"' + JsonEscape(Values[I]) + '"';
  end;
  Result := Result + ']';
end;

function HasOnlyAllowedCharacters(const Value, Allowed: String): Boolean;
var
  I: Integer;
begin
  Result := Length(Value) > 0;
  for I := 1 to Length(Value) do
    if Pos(Value[I], Allowed) = 0 then begin
      Result := False;
      Exit;
    end;
end;

function IsValidManager(const Value: String): Boolean;
var
  I: Integer;
begin
  Result := (Length(Value) > 0) and (Length(Value) <= 253);
  for I := 1 to Length(Value) do
    if Pos(Value[I], 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-') = 0 then begin
      Result := False;
      Exit;
    end;
end;

function GetExistingWazuhManager: String;
var
  Data: AnsiString;
  Configuration: String;
  StartPosition: Integer;
  EndPosition: Integer;
begin
  Result := '';
  if not LoadStringFromFile('C:\Program Files (x86)\ossec-agent\ossec.conf', Data) then Exit;
  Configuration := Utf8Decode(Data);
  StartPosition := Pos('<address>', Configuration);
  if StartPosition = 0 then Exit;
  StartPosition := StartPosition + Length('<address>');
  EndPosition := Pos('</address>', Copy(Configuration, StartPosition, Length(Configuration)));
  if EndPosition = 0 then Exit;
  Result := Trim(Copy(Configuration, StartPosition, EndPosition - 1));
end;

{ Upgrade/repair: an enrolled endpoint keeps its credential when the key is left empty. The
  installer only reuses it for the same console URL, so a typo cannot silently re-point it. }
function ReadExistingDlpUrl: String;
var
  Contents: AnsiString;
  Text: String;
  Marker: String;
  StartAt: Integer;
  Rest: String;
  EndAt: Integer;
begin
  Result := '';
  if not LoadStringFromFile(ExpandConstant('{commonappdata}\B89\Ferrispector\config.json'), Contents) then Exit;
  Text := String(Contents);
  Marker := '"control_plane_url"';
  StartAt := Pos(Marker, Text);
  if StartAt = 0 then Exit;
  Rest := Copy(Text, StartAt + Length(Marker), 600);
  StartAt := Pos('"', Rest);
  if StartAt = 0 then Exit;
  Rest := Copy(Rest, StartAt + 1, 600);
  EndAt := Pos('"', Rest);
  if EndAt = 0 then Exit;
  Result := Copy(Rest, 1, EndAt - 1);
end;

function IsHexDigit(C: Char): Boolean;
begin
  Result := Pos(C, '0123456789abcdefABCDEF') > 0;
end;

{ Descarga de un clic: RabbitDLP-Setup_<host>[~puerto]_<64 hex>[ (n)].exe. Mismo contrato que
  PROVISIONED_FILE_NAME en apps/api/src/soc/dlp-provisioning.ts. Un nombre que no encaja deja el
  asistente en modo manual (URL y clave de la consola). }
function ParseProvisionedName(const FileName: String; var Url, Token: String): Boolean;
var
  Name, Lower, Host, Port, Rest: String;
  I, Separator: Integer;
begin
  Result := False;
  Url := '';
  Token := '';
  Name := FileName;
  Lower := Lowercase(Name);
  if Copy(Lower, Length(Lower) - 3, 4) <> '.exe' then Exit;
  Name := Copy(Name, 1, Length(Name) - 4);
  { Sufijo de duplicado del navegador: «nombre (1)» o «nombre(1)». }
  if (Length(Name) > 0) and (Name[Length(Name)] = ')') then begin
    I := Length(Name) - 1;
    while (I > 0) and (Pos(Name[I], '0123456789') > 0) do I := I - 1;
    if (I > 0) and (Name[I] = '(') and (I < Length(Name) - 1) then begin
      Name := Copy(Name, 1, I - 1);
      if (Length(Name) > 0) and (Name[Length(Name)] = ' ') then Name := Copy(Name, 1, Length(Name) - 1);
    end;
  end;
  if Lowercase(Copy(Name, 1, 16)) <> 'rabbitdlp-setup_' then Exit;
  Rest := Copy(Name, 17, Length(Name));
  Separator := Pos('_', Rest);
  if Separator < 2 then Exit;
  Host := Lowercase(Copy(Rest, 1, Separator - 1));
  Token := Lowercase(Copy(Rest, Separator + 1, Length(Rest)));
  if Length(Token) <> 64 then Exit;
  for I := 1 to 64 do if not IsHexDigit(Token[I]) then Exit;
  Port := '';
  Separator := Pos('~', Host);
  if Separator > 0 then begin
    Port := Copy(Host, Separator + 1, Length(Host));
    Host := Copy(Host, 1, Separator - 1);
    if (Length(Port) < 1) or (Length(Port) > 5) or not HasOnlyAllowedCharacters(Port, '0123456789') then Exit;
    if (StrToIntDef(Port, 0) < 1) or (StrToIntDef(Port, 0) > 65535) then Exit;
  end;
  if (Length(Host) < 1) or (Length(Host) > 253) or not IsValidManager(Host) then Exit;
  Url := 'https://' + Host;
  if Port <> '' then Url := Url + ':' + Port;
  Result := True;
end;

{ Autorización grabada dentro del instalador por la consola al descargarlo (docs/33): al final del
  archivo va «RABBITDLP-PROVISION=<nombre aprovisionado>» seguido de un byte 0. Así renombrar el
  archivo (WhatsApp, Teams, una copia en USB) no lo deja sin autorización. En un instalador firmado
  la marca va dentro de la tabla de certificados, que Authenticode no incluye en la firma. }
function ReadProvisioningTag(var Url, Token: String): Boolean;
var
  Stream: TFileStream;
  Buffer: AnsiString;
  Text: String;
  Marker: String;
  Size: Int64;
  Count: Integer;
  StartAt: Integer;
  EndAt: Integer;
begin
  Result := False;
  Url := '';
  Token := '';
  try
    Stream := TFileStream.Create(ExpandConstant('{srcexe}'), fmOpenRead or fmShareDenyNone);
    try
      Size := Stream.Size;
      Count := 1024;
      if Size < Count then Count := Size;
      Stream.Seek(Size - Count, soFromBeginning);
      SetLength(Buffer, Count);
      Stream.ReadBuffer(Buffer, Count);
    finally
      Stream.Free;
    end;
  except
    Exit;
  end;
  Text := String(Buffer);
  Marker := 'RABBITDLP-PROVISION=';
  StartAt := Pos(Marker, Text);
  if StartAt = 0 then Exit;
  Text := Copy(Text, StartAt + Length(Marker), 400);
  EndAt := Pos(#0, Text);
  if EndAt < 2 then Exit;
  Result := ParseProvisionedName(Copy(Text, 1, EndAt - 1), Url, Token);
end;

{ La misma consola aunque una URL lleve barra final o mayúsculas (config.json guarda la que se
  escribió a mano en instalaciones anteriores). }
function NormalizedUrl(const Value: String): String;
begin
  Result := Lowercase(Trim(Value));
  while (Length(Result) > 8) and (Result[Length(Result)] = '/') do
    Result := Copy(Result, 1, Length(Result) - 1);
end;

function PayloadArchitecture: String;
begin
  if IsArm64 then Result := 'arm64' else Result := 'x64';
end;

procedure UpdateScopeControls;
begin
  WatchRoots.Enabled := ScopeFolders.Checked;
  AddWatchRootButton.Enabled := ScopeFolders.Checked;
  RemoveWatchRootButton.Enabled := ScopeFolders.Checked;
end;

procedure ScopeClick(Sender: TObject);
begin
  UpdateScopeControls;
end;

procedure AddWatchRootClick(Sender: TObject);
var
  SelectedDirectory: String;
begin
  SelectedDirectory := '';
  if BrowseForFolder('Selecciona una carpeta local aprobada para vigilar', SelectedDirectory, False) then begin
    if Copy(SelectedDirectory, 1, 2) = '\\' then begin
      MsgBox('RabbitDLP admite carpetas locales. No se pueden elegir rutas de red.', mbError, MB_OK);
      Exit;
    end;
    if WatchRoots.Items.IndexOf(SelectedDirectory) >= 0 then begin
      MsgBox('Esa carpeta ya está en la lista.', mbInformation, MB_OK);
      Exit;
    end;
    WatchRoots.Items.Add(SelectedDirectory);
    WatchRoots.ItemIndex := WatchRoots.Items.Count - 1;
  end;
end;

procedure RemoveWatchRootClick(Sender: TObject);
var
  I: Integer;
begin
  I := WatchRoots.ItemIndex;
  if I >= 0 then WatchRoots.Items.Delete(I);
  if WatchRoots.Items.Count > 0 then WatchRoots.ItemIndex := WatchRoots.Items.Count - 1;
end;

{ Sin modo manual (docs/33): quien instala no escribe ni la URL de la consola, ni una clave de DLP,
  ni datos de Wazuh. Un instalador sin autorización (ni grabada, ni en el nombre, ni /PROVISION=)
  solo sirve para reparar un equipo ya conectado. }
function InitializeSetup: Boolean;
var
  Url: String;
  Token: String;
begin
  Result := True;
  if ReadProvisioningTag(Url, Token) then Exit;
  if ParseProvisionedName(ExtractFileName(ExpandConstant('{srcexe}')), Url, Token) then Exit;
  if ExpandConstant('{param:PROVISION|}') <> '' then Exit;
  if ReadExistingDlpUrl <> '' then Exit;
  if WizardSilent then
    Log('RabbitDLP: el instalador no trae autorización; descárgalo desde la consola B89.')
  else
    MsgBox('Este instalador de RabbitDLP no trae la autorización de tu organización.' + #13#10#13#10 +
      'Descárgalo de nuevo desde la consola B89, en «DLP de endpoints» → «Descargar RabbitDLP». Ese instalador ' +
      'se conecta solo: no pide URL, claves ni datos de Wazuh.', mbError, MB_OK);
  Result := False;
end;

procedure InitializeWizard;
var
  ClientKeyContents: AnsiString;
begin
  WazuhAlreadyInstalled := RegKeyExists(HKEY_LOCAL_MACHINE, 'SYSTEM\CurrentControlSet\Services\WazuhSvc');
  WazuhAlreadyEnrolled := False;
  if WazuhAlreadyInstalled then begin
    WazuhAlreadyEnrolled := LoadStringFromFile('C:\Program Files (x86)\ossec-agent\client.keys', ClientKeyContents) and
      (Length(ClientKeyContents) > 0);
    ClientKeyContents := '';
  end;

  ExistingDlpUrl := ReadExistingDlpUrl;
  ExistingDlpEnrollment := ExistingDlpUrl <> '';
  { Autorización de la descarga de un clic: nombre del archivo o, en despliegues silenciosos
    (Intune, GPO), /SERVER=https://host y /PROVISION=<64 hex>. }
  Provisioned := ReadProvisioningTag(ProvisionedUrl, ProvisionedToken);
  if not Provisioned then
    Provisioned := ParseProvisionedName(ExtractFileName(ExpandConstant('{srcexe}')), ProvisionedUrl, ProvisionedToken);
  if not Provisioned and (ExpandConstant('{param:PROVISION|}') <> '') then begin
    ProvisionedUrl := Trim(ExpandConstant('{param:SERVER|}'));
    ProvisionedToken := Lowercase(Trim(ExpandConstant('{param:PROVISION|}')));
    Provisioned := (Copy(Lowercase(ProvisionedUrl), 1, 8) = 'https://') and (Length(ProvisionedToken) = 64);
  end;
  { Reparación o actualización del mismo equipo: se conserva su conexión y su alcance; la
    autorización nueva no se consume (no se crea un equipo duplicado en la consola). }
  KeepScope := ExistingDlpEnrollment and
    ((not Provisioned) or (NormalizedUrl(ProvisionedUrl) = NormalizedUrl(ExistingDlpUrl)));

  { Bienvenida = página del clic: ilustración B89 a la izquierda, qué va a pasar y el alias. }
  WizardForm.WelcomeLabel2.AutoSize := False;
  WizardForm.WelcomeLabel2.Height := ScaleY(96);
  ConnectNote := WizardForm.WelcomeLabel2;
  if KeepScope then
    ConnectNote.Caption := 'Este equipo ya está conectado a ' + ExistingDlpUrl + '.' + #13#10#13#10 +
      'RabbitDLP se actualizará y conservará su conexión, su alcance y su cuarentena.'
  else if Provisioned then
    ConnectNote.Caption := 'Este instalador ya viene autorizado por tu organización para conectar el equipo con B89 (' +
      ProvisionedUrl + ').' + #13#10#13#10 +
      'Revisa los discos locales del equipo en modo detección. No envía el contenido de tus archivos.'
  else
    ConnectNote.Caption := 'Necesitarás la URL de la consola B89 y una clave de «DLP de endpoints → Conectar un equipo».' + #13#10#13#10 +
      'Si descargas el instalador con «Descargar RabbitDLP» en la consola, no hace falta clave.';
  ConnectChips := TNewStaticText.Create(WizardForm);
  ConnectChips.Parent := WizardForm.WelcomePage;
  ConnectChips.Left := WizardForm.WelcomeLabel2.Left;
  ConnectChips.Top := WizardForm.WelcomeLabel2.Top + WizardForm.WelcomeLabel2.Height + ScaleY(4);
  ConnectChips.Width := WizardForm.WelcomeLabel2.Width;
  ConnectChips.AutoSize := False;
  ConnectChips.WordWrap := True;
  ConnectChips.Height := ScaleY(30);
  ConnectChips.Caption := '✓  Política base y solo detección' + #13#10 + '✓  Credencial propia, revocable desde la consola';
  ConnectChips.Font.Style := [fsBold];
  ConnectChips.Font.Color := $009958FF;
  AliasLabel := TNewStaticText.Create(WizardForm);
  AliasLabel.Parent := WizardForm.WelcomePage;
  AliasLabel.Left := WizardForm.WelcomeLabel2.Left;
  AliasLabel.Top := ConnectChips.Top + ConnectChips.Height + ScaleY(8);
  AliasLabel.Width := WizardForm.WelcomeLabel2.Width;
  AliasLabel.Caption := 'Nombre para mostrar en la consola (opcional)';
  AliasLabel.Font.Style := [fsBold];
  AliasEdit := TNewEdit.Create(WizardForm);
  AliasEdit.Parent := WizardForm.WelcomePage;
  AliasEdit.Left := WizardForm.WelcomeLabel2.Left;
  AliasEdit.Top := AliasLabel.Top + AliasLabel.Height + ScaleY(6);
  AliasEdit.Width := WizardForm.WelcomeLabel2.Width;
  AliasEdit.MaxLength := 64;
  AliasEdit.Text := ExpandConstant('{param:ALIAS|}');
  ConnectChips.Visible := not KeepScope;
  AliasLabel.Visible := not KeepScope;
  AliasEdit.Visible := not KeepScope;
  if not KeepScope then begin
    with TNewStaticText.Create(WizardForm) do begin
      Parent := WizardForm.WelcomePage;
      Left := WizardForm.WelcomeLabel2.Left;
      Top := AliasEdit.Top + AliasEdit.Height + ScaleY(4);
      Width := WizardForm.WelcomeLabel2.Width;
      AutoSize := False;
      WordWrap := True;
      Height := ScaleY(30);
      Caption := 'Nombre real del equipo: ' + GetComputerNameString;
    end;
  end;

  WazuhPage := CreateInputQueryPage(wpWelcome,
    'Conexión con Wazuh', 'RabbitDLP envía sus alertas a un agente Wazuh instalado en este equipo.',
    'Escribe el servidor que recibe a los agentes, por ejemplo agents.dev.security.b89.io. No es la URL de la consola.');
  WazuhPage.Add('Administrador Wazuh (nombre de host o IP)', False);
  WazuhPage.Add('Grupo Wazuh (debe existir en el administrador)', False);
  WazuhPage.Add('Nombre de este equipo en Wazuh (opcional)', False);
  WazuhPage.Values[1] := ExpandConstant('{param:WAZUHGROUP|default}');
  WazuhPage.Values[0] := ExpandConstant('{param:WAZUHMANAGER|}');
  if WazuhAlreadyInstalled then WazuhPage.Values[0] := GetExistingWazuhManager;

  WazuhCredentialsPage := CreateInputQueryPage(WazuhPage.ID,
    'Registro de Wazuh', 'Wazuh necesita instalarse o terminar el registro en este equipo.',
    'Introduce la contraseña de registro. Si ya existe authd.pass de un intento anterior, puedes dejarla vacía.');
  WazuhCredentialsPage.Add('Contraseña de registro de Wazuh', True);
  WazuhCredentialsPage.Values[0] := '';

  WatchPage := CreateCustomPage(WazuhCredentialsPage.ID,
    'Qué revisa RabbitDLP', 'Elige el alcance de la inspección en este equipo.');
  ScopeVolumes := TNewRadioButton.Create(WizardForm);
  ScopeVolumes.Parent := WatchPage.Surface;
  ScopeVolumes.Left := 0;
  ScopeVolumes.Top := 0;
  ScopeVolumes.Width := WatchPage.SurfaceWidth;
  ScopeVolumes.Caption := 'Discos locales fijos (recomendado): sin Windows, programas, perfiles técnicos ni cachés';
  ScopeVolumes.Checked := True;
  ScopeVolumes.OnClick := @ScopeClick;
  ScopeFolders := TNewRadioButton.Create(WizardForm);
  ScopeFolders.Parent := WatchPage.Surface;
  ScopeFolders.Left := 0;
  ScopeFolders.Top := ScopeVolumes.Top + ScopeVolumes.Height + ScaleY(6);
  ScopeFolders.Width := WatchPage.SurfaceWidth;
  ScopeFolders.Caption := 'Solo las carpetas locales que apruebe (incluidas sus subcarpetas)';
  ScopeFolders.OnClick := @ScopeClick;
  WatchRootNote := TNewStaticText.Create(WizardForm);
  WatchRootNote.Parent := WatchPage.Surface;
  WatchRootNote.Left := 0;
  WatchRootNote.Top := ScopeFolders.Top + ScopeFolders.Height + ScaleY(8);
  WatchRootNote.Width := WatchPage.SurfaceWidth;
  WatchRootNote.Height := ScaleY(20);
  WatchRootNote.Caption := 'Carpetas aprobadas (solo locales; no se admiten rutas de red):';

  WatchRoots := TNewListBox.Create(WizardForm);
  WatchRoots.Parent := WatchPage.Surface;
  WatchRoots.Left := 0;
  WatchRoots.Top := WatchRootNote.Top + WatchRootNote.Height + ScaleY(4);
  WatchRoots.Width := WatchPage.SurfaceWidth - ScaleX(100);
  WatchRoots.Height := ScaleY(110);
  WatchRoots.TabOrder := 0;

  AddWatchRootButton := TNewButton.Create(WizardForm);
  AddWatchRootButton.Parent := WatchPage.Surface;
  AddWatchRootButton.Left := WatchRoots.Left + WatchRoots.Width + ScaleX(10);
  AddWatchRootButton.Top := WatchRoots.Top;
  AddWatchRootButton.Width := ScaleX(88);
  AddWatchRootButton.Caption := 'Añadir...';
  AddWatchRootButton.OnClick := @AddWatchRootClick;
  AddWatchRootButton.TabOrder := 1;

  RemoveWatchRootButton := TNewButton.Create(WizardForm);
  RemoveWatchRootButton.Parent := WatchPage.Surface;
  RemoveWatchRootButton.Left := AddWatchRootButton.Left;
  RemoveWatchRootButton.Top := AddWatchRootButton.Top + AddWatchRootButton.Height + ScaleY(8);
  RemoveWatchRootButton.Width := AddWatchRootButton.Width;
  RemoveWatchRootButton.Caption := 'Quitar';
  RemoveWatchRootButton.OnClick := @RemoveWatchRootClick;
  RemoveWatchRootButton.TabOrder := 2;
  UpdateScopeControls;

  if ExistingDlpEnrollment then
    DlpPage := CreateInputQueryPage(WatchPage.ID,
      'Conectar con B89', 'Este equipo ya está inscrito en DLP de endpoints.',
      'Para actualizar o reparar RabbitDLP deja la clave vacía: se conserva la conexión actual con la misma consola. Pega una clave nueva solo si quieres inscribirlo de nuevo.')
  else
    DlpPage := CreateInputQueryPage(WatchPage.ID,
      'Conectar con B89', 'Usa la clave de un solo uso creada en DLP de endpoints.',
      'Escribe la URL base HTTPS de B89 (por ejemplo, https://dev.security.b89.io), sin una pantalla ni la ruta /api. La clave se consume al inscribir este equipo y no se guarda en RabbitDLP.');
  DlpPage.Add('URL HTTPS de la consola B89', False);
  DlpPage.Add('Clave de inscripción de DLP', True);
  if ExistingDlpEnrollment then DlpPage.Values[0] := ExistingDlpUrl;
  if Provisioned and not KeepScope then begin
    DlpPage.Values[0] := ProvisionedUrl;
    DlpPage.Values[1] := ProvisionedToken;
  end;
  ProvisionedToken := '';

  QueuePage := CreateOutputProgressPage('Instalando RabbitDLP', 'Preparando la instalación...');
  QueuePage.SetProgress(0, 100);
  QueueList := TNewListBox.Create(WizardForm);
  QueueList.Parent := QueuePage.Surface;
  QueueList.Left := 0;
  QueueList.Top := ScaleY(60);
  QueueList.Width := QueuePage.SurfaceWidth;
  QueueList.Height := QueuePage.SurfaceHeight - ScaleY(104);
  QueueList.TabOrder := 0;

  QueueTitles[1] := 'Verificar paquete, arquitectura y autorización';
  QueueTitles[2] := 'Conectar el agente Wazuh';
  QueueTitles[3] := 'Instalar motor y reglas';
  QueueTitles[4] := 'Inscribir el equipo en B89 (política base)';
  QueueTitles[5] := 'Vincular la telemetría con Wazuh';
  QueueTitles[6] := 'Iniciar RabbitDLP en Windows';
  QueueTitles[7] := 'RabbitDLP quedó conectado';
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  { An existing enrolled agent does not need manual manager, group or registration input.
    Keep the advanced fallback visible when its manager cannot be detected. The PowerShell
    installer independently verifies the manager before changing the endpoint. }
  Result := ((PageID = WazuhPage.ID) and WazuhAlreadyEnrolled and
    IsValidManager(Trim(WazuhPage.Values[0]))) or
    ((PageID = WazuhCredentialsPage.ID) and WazuhAlreadyEnrolled);
  { Instalación de un clic: el servidor y la autorización ya están en el instalador y el alcance
    por defecto son los discos locales fijos. Una reparación conserva conexión y alcance. }
  { Instalación aprovisionada: el administrador Wazuh y su contraseña de registro llegan de la
    consola con la autorización; quien instala solo escribe el nombre del equipo. }
  { Wazuh nunca se pregunta (docs/33): el administrador, el grupo y la contraseña de registro llegan
    de la consola B89 con la autorización del instalador, o se conserva el agente ya inscrito. }
  if (PageID = WazuhPage.ID) or (PageID = WazuhCredentialsPage.ID) then Result := True;
  { RabbitDLP inspecciona siempre todo el equipo (discos locales fijos con exclusiones técnicas). }
  if PageID = WatchPage.ID then Result := True;
  if (PageID = DlpPage.ID) and (Provisioned or KeepScope) then Result := True;
  if (PageID = wpReady) and (Provisioned or KeepScope) then Result := True;
end;

procedure CurPageChanged(CurPageID: Integer);
var
  LastPage: Integer;
begin
  { Sin página de resumen en la instalación de un clic: el botón de la última página visible
    instala. Con un agente Wazuh inscrito y su administrador detectado es la primera página. }
  LastPage := wpWelcome;
  if (Provisioned or KeepScope) and (CurPageID = LastPage) then
    WizardForm.NextButton.Caption := SetupMessage(msgButtonInstall);
  if CurPageID = wpFinished then begin
    if KeepScope then
      WizardForm.FinishedLabel.Caption := 'RabbitDLP se actualizó y conserva su conexión con B89.'
    else
      WizardForm.FinishedLabel.Caption := 'RabbitDLP quedó instalado y conectado a ' + Trim(DlpPage.Values[0]) +
        '. Empieza en modo detección con la política base; el equipo aparecerá en «DLP de endpoints» en menos de un minuto.';
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Manager: String;
  GroupName: String;
  Url: String;
begin
  Result := True;
  if CurPageID = WazuhPage.ID then begin
    Manager := Trim(WazuhPage.Values[0]);
    GroupName := Trim(WazuhPage.Values[1]);
    if not IsValidManager(Manager) then begin
      MsgBox('Escribe solo el nombre de host o la IP del administrador Wazuh, sin https:// ni puerto. Por ejemplo: agents.dev.security.b89.io.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    if (Length(GroupName) = 0) or (Length(GroupName) > 255) or
       not HasOnlyAllowedCharacters(GroupName, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.,-') then begin
      MsgBox('El grupo Wazuh debe existir en el administrador y solo puede contener letras, números, punto, coma, guion y guion bajo. Usa default si no tienes un grupo personalizado.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    if (Trim(WazuhPage.Values[2]) <> '') and
       not HasOnlyAllowedCharacters(Trim(WazuhPage.Values[2]), 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-') then begin
      MsgBox('El nombre del equipo en Wazuh contiene caracteres no admitidos.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
  end;
  if CurPageID = WazuhCredentialsPage.ID then begin
    if not WazuhAlreadyEnrolled and (Length(WazuhCredentialsPage.Values[0]) = 0) and
       not FileExists('C:\Program Files (x86)\ossec-agent\authd.pass') then begin
      MsgBox('Es necesaria la contraseña de registro porque Wazuh aún no ha registrado el agente.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
  end;
  if CurPageID = wpWelcome then begin
    if (Pos('<', AliasEdit.Text) > 0) or (Pos('>', AliasEdit.Text) > 0) then begin
      MsgBox('El alias no puede contener < ni >.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
  end;
  if CurPageID = WatchPage.ID then begin
    if ScopeFolders.Checked and (WatchRoots.Items.Count = 0) then begin
      MsgBox('Añade al menos una carpeta local aprobada.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
  end;
  if CurPageID = DlpPage.ID then begin
    Url := Trim(DlpPage.Values[0]);
    if (Copy(Lowercase(Url), 1, 8) <> 'https://') or (Length(Url) <= 8) then begin
      MsgBox('La URL de la consola debe empezar con https://.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    if (Trim(DlpPage.Values[1]) = '') and
       not (ExistingDlpEnrollment and (NormalizedUrl(Url) = NormalizedUrl(ExistingDlpUrl))) then begin
      MsgBox('Pega la clave de inscripción de un solo uso.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
  end;
end;

{ Instalación silenciosa (/VERYSILENT): las páginas no se validan, así que se comprueba aquí que
  hay servidor, autorización o conexión previa, y administrador Wazuh. }
function MissingInstallData: String;
begin
  Result := '';
  if Copy(Lowercase(Trim(DlpPage.Values[0])), 1, 8) <> 'https://' then
    Result := 'Falta la URL HTTPS de la consola B89.'
  else if (Trim(DlpPage.Values[1]) = '') and not KeepScope then
    Result := 'Falta la autorización de instalación. Descarga RabbitDLP desde «DLP de endpoints» en la consola B89.'
  ;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo,
  MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
var
  I: Integer;
begin
  Result := MemoDirInfo + NewLine + NewLine + 'Conexión de Wazuh:' + NewLine +
    Space + Trim(WazuhPage.Values[0]) + NewLine + NewLine;
  if Trim(AliasEdit.Text) <> '' then
    Result := Result + 'Alias en la consola:' + NewLine + Space + Trim(AliasEdit.Text) + NewLine + NewLine;
  if ScopeVolumes.Checked then
    Result := Result + 'Alcance:' + NewLine + Space + 'Discos locales fijos, en modo detección' + NewLine
  else begin
    Result := Result + 'Carpetas aprobadas:' + NewLine;
    for I := 0 to WatchRoots.Items.Count - 1 do
      Result := Result + Space + WatchRoots.Items[I] + NewLine;
  end;
  Result := Result + NewLine + 'Consola de DLP:' + NewLine +
    Space + Trim(DlpPage.Values[0]) + NewLine +
    Space + 'Clave de inscripción: se consume una sola vez y no aparece en este resumen.';
end;

function GetDlpControlPlaneUrl(Param: String): String;
begin
  Result := Trim(DlpPage.Values[0]);
end;

function PayloadSha256Value: String;
begin
#ifdef Universal
  if PayloadArchitecture = 'arm64' then Result := '{#PayloadArm64Sha256}' else Result := '{#PayloadX64Sha256}';
#else
  Result := '{#PayloadSha256}';
#endif
end;

function PayloadNameValue: String;
begin
#ifdef Universal
  if PayloadArchitecture = 'arm64' then Result := '{#PayloadArm64Name}' else Result := '{#PayloadX64Name}';
#else
  Result := '{#PayloadName}';
#endif
end;

function BuildSetupSettings: String;
var
  I: Integer;
  WatchJson: String;
  SettingsJson: String;
  PasswordValue: String;
  AgentName: String;
  ScopeValue: String;
  PackagesJson: String;
  TokenValue: String;
  CheckTokenValue: String;
begin
  if KeepScope then ScopeValue := 'keep'
  else ScopeValue := 'fixed-volumes';
  { La autorización no se consume al reparar el mismo equipo. }
  TokenValue := DlpPage.Values[1];
  if KeepScope then TokenValue := '';
  { Al reparar no se consume la autorización, pero se consulta (sin consumirla) para recibir los
    datos de Wazuh de la consola. }
  CheckTokenValue := '';
  if Provisioned and (NormalizedUrl(ProvisionedUrl) = NormalizedUrl(Trim(DlpPage.Values[0]))) then CheckTokenValue := ProvisionedToken;
  PackagesJson := '[{"architecture":"' + PayloadArchitecture + '","path":"' + JsonEscape(PayloadFilePath) + '","sha256":"' + PayloadSha256Value + '"}]';
  WatchJson := '[';
  for I := 0 to WatchRoots.Items.Count - 1 do begin
    if I > 0 then WatchJson := WatchJson + ',';
    WatchJson := WatchJson + '"' + JsonEscape(WatchRoots.Items[I]) + '"';
  end;
  WatchJson := WatchJson + ']';
  if ScopeValue <> 'folders' then WatchJson := '[]';
  PasswordValue := '';
  if not WazuhAlreadyEnrolled then PasswordValue := WazuhCredentialsPage.Values[0];
  AgentName := Trim(WazuhPage.Values[2]);
  SettingsJson := '{' +
    '"packagePath":"' + JsonEscape(PayloadFilePath) + '",' +
    '"packageSha256":"' + PayloadSha256Value + '",' +
    '"packages":' + PackagesJson + ',' +
    '"scopeMode":"' + ScopeValue + '",' +
    '"displayName":"' + JsonEscape(Trim(AliasEdit.Text)) + '",' +
    { Solo un administrador indicado a mano en un despliegue silencioso (/WAZUHMANAGER=); si no, el
      instalador usa el que entrega la consola B89. }
    '"wazuhManager":"' + JsonEscape(Trim(ExpandConstant('{param:WAZUHMANAGER|}'))) + '",' +
    '"wazuhAgentGroup":"' + JsonEscape(Trim(WazuhPage.Values[1])) + '",' +
    '"wazuhAgentName":"' + JsonEscape(AgentName) + '",' +
    '"watchRoots":' + WatchJson + ',' +
    '"dlpControlPlaneUrl":"' + JsonEscape(Trim(DlpPage.Values[0])) + '",' +
    '"dlpEnrollmentToken":"' + JsonEscape(TokenValue) + '",' +
    '"provisioningCheckToken":"' + JsonEscape(CheckTokenValue) + '",' +
    '"wazuhRegistrationPassword":"' + JsonEscape(PasswordValue) + '"' +
    '}';
  Result := SettingsJson;
end;

procedure UpdateInstallationQueue;
var
  Contents: AnsiString;
  Line: String;
  P1: Integer;
  P2: Integer;
  StepNumber: Integer;
  Percent: Integer;
  MessageText: String;
begin
  if not LoadStringFromFile(SetupProgressPath, Contents) then Exit;
  Line := Utf8Decode(Contents);
  P1 := Pos('|', Line);
  if P1 = 0 then Exit;
  P2 := Pos('|', Copy(Line, P1 + 1, Length(Line)));
  if P2 = 0 then Exit;
  P2 := P2 + P1;
  StepNumber := StrToIntDef(Copy(Line, 1, P1 - 1), 0);
  Percent := StrToIntDef(Copy(Line, P1 + 1, P2 - P1 - 1), 0);
  MessageText := Copy(Line, P2 + 1, Length(Line));
  if (StepNumber < 1) or (StepNumber > 7) then Exit;
  while LastQueueStep < StepNumber do begin
    if LastQueueStep > 0 then QueueList.Items[LastQueueStep - 1] := '✓ ' + QueueTitles[LastQueueStep];
    LastQueueStep := LastQueueStep + 1;
    QueueList.Items.Add('● ' + QueueTitles[LastQueueStep]);
    QueueList.ItemIndex := QueueList.Items.Count - 1;
  end;
  QueueList.Items[StepNumber - 1] := '● ' + QueueTitles[StepNumber] + ' — ' + MessageText;
  QueuePage.SetText('Instalando RabbitDLP', MessageText);
  QueuePage.SetProgress(Percent, 100);
end;

function RunRabbitDlpInstaller: Boolean;
var
  ExecuteInfo: TShellExecuteInfo;
  WaitResult: Cardinal;
  ExitCode: Cardinal;
  ErrorText: String;
  PowerShellPath: String;
  Parameters: String;
  Settings: String;
  ErrorContents: AnsiString;
  AclResult: Integer;
begin
  Result := False;
  ErrorText := '';
#ifdef SimulateInstallFailure
  { Solo pruebas de la instalación atómica (nunca en una release). }
  LastInstallError := 'Fallo simulado del instalador de RabbitDLP.';
  Exit;
#endif
  SetupSettingsPath := ExpandConstant('{tmp}\rabbitdlp-setup.json');
  SetupProgressPath := ExpandConstant('{tmp}\rabbitdlp-progress.txt');
  SetupErrorPath := SetupProgressPath + '.error';
  PayloadFilePath := ExpandConstant('{tmp}\') + PayloadNameValue;
  ExtractTemporaryFile(PayloadNameValue);
  ExtractTemporaryFile('install-windows-endpoint.ps1');
  ExtractTemporaryFile('rabbitdlp-package-contract.ps1');
#ifdef WazuhMsiPath
  ExtractTemporaryFile('{#WazuhMsiName}');
#endif
  Settings := BuildSetupSettings;
  if not SaveStringToFile(SetupSettingsPath, Utf8Encode(Settings), False) then begin
    ErrorText := 'No se pudieron preparar los datos temporales de RabbitDLP.';
    LastInstallError := ErrorText;
    Exit;
  end;
  Settings := '';

  if not Exec(ExpandConstant('{sys}\icacls.exe'),
    '"' + SetupSettingsPath + '" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F',
    ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, AclResult) or (AclResult <> 0) then begin
    DeleteFile(SetupSettingsPath);
    LastInstallError := 'Windows no pudo restringir los permisos de los datos temporales de RabbitDLP.';
    Exit;
  end;

  (* Setup is a 32-bit process and ShellExecuteEx does not disable WOW64 redirection, so the
     sys constant opened SysWOW64 PowerShell. sysnative is the native host on x64 and ARM64. *)
  PowerShellPath := ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe');
  Parameters := '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' +
    '"' + ExpandConstant('{tmp}\install-windows-endpoint.ps1') + '"' +
    ' -SetupConfigPath "' + SetupSettingsPath + '"' +
    ' -ProgressFilePath "' + SetupProgressPath + '"';

  QueuePage.SetText('Instalando RabbitDLP', 'Verificando el paquete y la arquitectura de Windows.');
  QueuePage.SetProgress(0, 100);
  QueuePage.Show;
  SetupProcessRunning := True;
  WizardForm.CancelButton.Enabled := False;
  LastQueueStep := 0;
  QueueList.Items.Clear;

  ExecuteInfo.cbSize := SizeOf(ExecuteInfo);
  ExecuteInfo.fMask := SEE_MASK_NOCLOSEPROCESS;
  ExecuteInfo.Wnd := WizardForm.Handle;
  ExecuteInfo.lpVerb := '';
  ExecuteInfo.lpFile := PowerShellPath;
  ExecuteInfo.lpParameters := Parameters;
  ExecuteInfo.lpDirectory := ExpandConstant('{tmp}');
  ExecuteInfo.nShow := SW_HIDE;
  ExecuteInfo.hInstApp := 0;
  ExecuteInfo.lpIDList := 0;
  ExecuteInfo.lpClass := '';
  ExecuteInfo.hkeyClass := 0;
  ExecuteInfo.dwHotKey := 0;
  ExecuteInfo.hMonitor := 0;
  ExecuteInfo.hProcess := 0;
  if not ShellExecuteEx(ExecuteInfo) then begin
    SetupProcessRunning := False;
    WizardForm.CancelButton.Enabled := True;
    QueuePage.Hide;
    DeleteFile(SetupSettingsPath);
    LastInstallError := 'No se pudo iniciar el instalador de RabbitDLP.';
    Exit;
  end;

  try
    repeat
      WaitResult := WaitForSingleObject(ExecuteInfo.hProcess, 100);
      UpdateInstallationQueue;
      if WaitResult <> WAIT_OBJECT_0 then Sleep(100);
    until WaitResult <> WAIT_TIMEOUT;
    if WaitResult <> WAIT_OBJECT_0 then
      ErrorText := 'No se pudo confirmar que la instalación terminara correctamente.'
    else begin
      if not GetExitCodeProcess(ExecuteInfo.hProcess, ExitCode) then
        ErrorText := 'No se pudo confirmar que la instalación terminara correctamente.'
      else if ExitCode <> 0 then begin
        ErrorText := 'RabbitDLP no pudo completar la instalación. Revisa la conexión con Wazuh, la consola B89 y el alcance elegido.';
        if LoadStringFromFile(SetupErrorPath, ErrorContents) then
          ErrorText := Utf8Decode(ErrorContents)
        else
          ErrorText := ErrorText + #13#10#13#10 + 'El proceso no pudo entregar su diagnóstico temporal. Si existe, revisa C:\ProgramData\B89\RabbitDLP\Logs\install-last-error.txt.';
      end;
    end;
    UpdateInstallationQueue;
  finally
    CloseHandle(ExecuteInfo.hProcess);
    SetupProcessRunning := False;
    WizardForm.CancelButton.Enabled := True;
    QueuePage.Hide;
    DeleteFile(SetupSettingsPath);
    DeleteFile(SetupProgressPath);
    DeleteFile(SetupErrorPath);
  end;

  if ErrorText <> '' then begin
    LastInstallError := ErrorText;
    Exit;
  end;

  QueueList.Items.Add('✓ ' + QueueTitles[7]);
  Result := True;
end;

{ Todo se instala y se comprueba aquí, antes de que Setup copie archivos o registre el
  desinstalador. Un error deja el equipo como estaba y Setup termina mostrando el motivo. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := MissingInstallData;
  if Result <> '' then Exit;
  LastInstallError := '';
  if not RunRabbitDlpInstaller then begin
    Result := LastInstallError;
    if Result = '' then Result := 'RabbitDLP no pudo completar la instalación.';
    Result := Result + #13#10#13#10 + 'No se instaló nada en este equipo. Diagnóstico: C:\ProgramData\B89\RabbitDLP\Logs\install-last-error.txt';
  end;
end;

procedure CancelButtonClick(CurPageID: Integer; var Cancel, Confirm: Boolean);
begin
  if SetupProcessRunning then begin
    Cancel := False;
    Confirm := False;
  end;
end;

{ Código de desinstalación (docs/33): un equipo conectado a B89 solo se desinstala con el código de
  un solo uso que la consola muestra al revocarlo. remove-windows-endpoint.ps1 -VerifyOnly lo valida
  con la consola y deja una autorización local de 15 minutos que usa la desinstalación. }
function UninstallVerifier(const CodeFile: String): Integer;
var
  ResultCode: Integer;
begin
  Result := 5;
  if Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
      '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\remove-windows-endpoint.ps1') +
      '" -VerifyOnly -UninstallCodeFile "' + CodeFile + '"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := ResultCode;
end;

function UninstallVerifyMessage(const Code: Integer): String;
begin
  case Code of
    2: Result := 'El código no es correcto. Escríbelo tal como lo muestra la consola B89.';
    3: Result := 'El código ya se usó, venció o se bloqueó por demasiados intentos. Pide uno nuevo a tu equipo de seguridad.';
    4: Result := 'Este equipo aún no fue revocado en la consola B89. Pide a tu equipo de seguridad que lo revoque para obtener el código.';
    5: Result := 'No se pudo validar el código con la consola B89. Revisa la conexión a Internet e inténtalo de nuevo.';
  else
    Result := 'No se pudo validar el código (error ' + IntToStr(Code) + '). No se modificó el equipo.';
  end;
end;

function VerifyUninstallCode(const Code: String): Integer;
var
  CodeFile: String;
begin
  CodeFile := AddBackslash(GetTempDir) + 'rabbitdlp-uninstall-' + IntToStr(Random(1000000000)) + '.txt';
  if not SaveStringToFile(CodeFile, Code, False) then begin
    Result := 5;
    Exit;
  end;
  Result := UninstallVerifier(CodeFile);
  DeleteFile(CodeFile);
end;

function AskUninstallCode: Boolean;
var
  Form: TSetupForm;
  Header: TPanel;
  Title, Subtitle, Hint, ErrorLabel: TNewStaticText;
  CodeEdit: TNewEdit;
  OkButton, CancelButton: TNewButton;
  Outcome: Integer;
begin
  Result := False;
  Form := CreateCustomForm(ScaleX(480), ScaleY(300), False, False);
  try
    Form.Caption := 'Desinstalar RabbitDLP · B89';
    Header := TPanel.Create(Form);
    Header.Parent := Form;
    Header.Left := 0;
    Header.Top := 0;
    Header.Width := Form.ClientWidth;
    Header.Height := ScaleY(76);
    Header.BevelOuter := bvNone;
    Header.Color := $6A3DFF; { #ff3d6a: gradiente B89 }
    Title := TNewStaticText.Create(Form);
    Title.Parent := Header;
    Title.Left := ScaleX(20);
    Title.Top := ScaleY(14);
    Title.Caption := 'Código de desinstalación';
    Title.Font.Size := 14;
    Title.Font.Style := [fsBold];
    Title.Font.Color := clWhite;
    Subtitle := TNewStaticText.Create(Form);
    Subtitle.Parent := Header;
    Subtitle.Left := ScaleX(20);
    Subtitle.Top := ScaleY(44);
    Subtitle.Caption := 'RabbitDLP protege este equipo por encargo de B89.';
    Subtitle.Font.Color := clWhite;
    Hint := TNewStaticText.Create(Form);
    Hint.Parent := Form;
    Hint.Left := ScaleX(20);
    Hint.Top := Header.Height + ScaleY(16);
    Hint.Width := Form.ClientWidth - ScaleX(40);
    Hint.AutoSize := False;
    Hint.WordWrap := True;
    Hint.Height := ScaleY(48);
    Hint.Caption := 'Para quitarlo, escribe el código de un solo uso que tu equipo de seguridad obtiene al revocar este equipo en la consola B89 (por ejemplo K7QM-4XTR-9PHC).';
    CodeEdit := TNewEdit.Create(Form);
    CodeEdit.Parent := Form;
    CodeEdit.Left := ScaleX(20);
    CodeEdit.Top := Hint.Top + Hint.Height + ScaleY(8);
    CodeEdit.Width := Form.ClientWidth - ScaleX(40);
    CodeEdit.MaxLength := 20;
    CodeEdit.CharCase := ecUpperCase;
    CodeEdit.Font.Size := 14;
    CodeEdit.Font.Name := 'Consolas';
    ErrorLabel := TNewStaticText.Create(Form);
    ErrorLabel.Parent := Form;
    ErrorLabel.Left := ScaleX(20);
    ErrorLabel.Top := CodeEdit.Top + CodeEdit.Height + ScaleY(8);
    ErrorLabel.Width := Form.ClientWidth - ScaleX(40);
    ErrorLabel.AutoSize := False;
    ErrorLabel.WordWrap := True;
    ErrorLabel.Height := ScaleY(40);
    ErrorLabel.Font.Color := $4158FF; { #ff5841 }
    ErrorLabel.Caption := '';
    OkButton := TNewButton.Create(Form);
    OkButton.Parent := Form;
    OkButton.Width := ScaleX(110);
    OkButton.Height := ScaleY(28);
    OkButton.Left := Form.ClientWidth - ScaleX(20) - OkButton.Width;
    OkButton.Top := Form.ClientHeight - ScaleY(20) - OkButton.Height;
    OkButton.Caption := 'Validar código';
    OkButton.ModalResult := mrOk;
    OkButton.Default := True;
    CancelButton := TNewButton.Create(Form);
    CancelButton.Parent := Form;
    CancelButton.Width := ScaleX(90);
    CancelButton.Height := ScaleY(28);
    CancelButton.Left := OkButton.Left - ScaleX(10) - CancelButton.Width;
    CancelButton.Top := OkButton.Top;
    CancelButton.Caption := 'Cancelar';
    CancelButton.ModalResult := mrCancel;
    CancelButton.Cancel := True;
    Form.ActiveControl := CodeEdit;
    while Form.ShowModal = mrOk do begin
      if Length(Trim(CodeEdit.Text)) < 12 then begin
        ErrorLabel.Caption := 'Escribe los 12 caracteres del código.';
        Continue;
      end;
      ErrorLabel.Caption := 'Validando con la consola B89…';
      Form.Refresh;
      Outcome := VerifyUninstallCode(Trim(CodeEdit.Text));
      if Outcome = 0 then begin
        Result := True;
        Exit;
      end;
      ErrorLabel.Caption := UninstallVerifyMessage(Outcome);
      if Outcome = 3 then CodeEdit.Text := '';
    end;
  finally
    Form.Free;
  end;
end;

function InitializeUninstall(): Boolean;
var
  Silent: String;
  Outcome: Integer;
begin
  { Desinstalación desatendida: /UNINSTALLCODE=XXXX-XXXX-XXXX. Sin inscripción en B89 el
    verificador acepta sin código (instalación local de prueba). }
  if UninstallSilent then begin
    Silent := ExpandConstant('{param:UNINSTALLCODE|}');
    if Silent = '' then Outcome := UninstallVerifier('') else Outcome := VerifyUninstallCode(Silent);
    if Outcome <> 0 then Log('RabbitDLP: desinstalación rechazada: ' + UninstallVerifyMessage(Outcome));
    Result := Outcome = 0;
    Exit;
  end;
  { Sin inscripción el verificador responde 0 sin pedir código. }
  if UninstallVerifier('') = 0 then begin
    Result := True;
    Exit;
  end;
  Result := AskUninstallCode;
end;

procedure InitializeUninstallProgressForm();
begin
  UninstallProgressForm.PageNameLabel.Caption := 'Desinstalando RabbitDLP';
  UninstallProgressForm.PageDescriptionLabel.Caption := 'Se detiene el agente y se quitan el motor y sus tareas. Wazuh y la cuarentena se conservan.';
end;
