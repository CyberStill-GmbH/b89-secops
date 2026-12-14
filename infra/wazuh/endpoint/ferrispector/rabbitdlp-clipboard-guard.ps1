#requires -Version 5.1
<#
  RabbitDLP: vigilante del portapapeles (docs/33).

  Corre en la sesión de cada persona (tarea «RabbitDLP Portapapeles», grupo Usuarios), porque el
  agente corre como SYSTEM y no ve el portapapeles. Lee el estado que publica el agente en
  %ProgramData%\B89\RabbitDLP\Guard\state.json. Cuando alguien copia (Ctrl+C, «Copiar» o arrastrar
  al portapapeles) un texto con una credencial o un archivo protegido:
    - con la acción «block» vacía el portapapeles y avisa a la persona;
    - deja un aviso en la bandeja (spool) para que el agente lo envíe al SOC.
  Nunca guarda la credencial en claro: el aviso lleva solo un extracto enmascarado.
#>
param(
  [string] $GuardRoot = (Join-Path $env:ProgramData 'B89\RabbitDLP\Guard'),
  [int] $PollMilliseconds = 350
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

# Una sola instancia por sesión: la tarea vuelve a lanzarlo cada 5 minutos.
$created = $false
$mutex = [Threading.Mutex]::new($true, 'Local\RabbitDLP.ClipboardGuard', [ref]$created)
if (-not $created) { exit 0 }

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -Namespace RabbitDlp -Name Clipboard -MemberDefinition @'
[DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
[DllImport("user32.dll")] public static extern IntPtr GetClipboardOwner();
[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
'@

# Mismos patrones que policy/starter-credentials.yar. B89_PII_EIGHT_DIGITS no se aplica al texto
# copiado: bloquearía fechas y teléfonos a cada rato.
$script:TextRules = [ordered]@{
  B89_CRED_PRIVATE_KEY_PEM = @('-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----')
  B89_CRED_GITHUB_TOKEN = @('gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{22,255}')
  B89_CRED_SLACK_TOKEN = @('xox[baprs]-[A-Za-z0-9-]{10,150}')
  B89_CRED_GOOGLE_API_KEY = @('AIza[0-9A-Za-z_-]{35}')
  B89_CRED_AZURE_STORAGE_KEY = @('(?i)AccountKey=[A-Za-z0-9+/=]{40,128}')
  B89_CRED_OPENAI_API_KEY = @('sk-proj-[A-Za-z0-9_-]{20,256}|sk-[A-Za-z0-9]{32,256}')
  # En un archivo hacen falta las dos líneas; al copiar basta la clave secreta o el par suelto.
  B89_CRED_AWS_ACCESS_KEY_PAIR = @('(?i)aws_secret_access_key["''\s:=]+[A-Za-z0-9/+]{40}|AKIA[0-9A-Z]{16}[\s\S]{0,200}?(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])')
  B89_SECRET_DATABASE_CONNECTION = @('(?i)(postgres(ql)?|mysql|mongodb(\+srv)?)://[^/:\s]{1,128}:[^@\s]{8,128}@')
  B89_SECRET_CREDENTIAL_ASSIGNMENT = @('(?i)(api[_-]?key|client[_-]?secret|access[_-]?token|password|private[_-]?key)', '[:=][\s"'']+[A-Za-z0-9._~+/-]{24,128}')
  B89_PII_PERU_DNI_CONTEXTUAL = @('(?i)(DNI|documento nacional de identidad|documento de identidad)', '\b[0-9]{8}\b')
  B89_PII_PERU_RUC_CONTEXTUAL = @('(?i)(RUC|registro unico de contribuyentes)', '\b[0-9]{11}\b')
}
$script:RuleLabels = @{
  B89_CRED_PRIVATE_KEY_PEM = 'una clave privada'; B89_CRED_GITHUB_TOKEN = 'un token de GitHub'
  B89_CRED_SLACK_TOKEN = 'un token de Slack'; B89_CRED_GOOGLE_API_KEY = 'una clave de API de Google'
  B89_CRED_AZURE_STORAGE_KEY = 'una clave de Azure Storage'; B89_CRED_OPENAI_API_KEY = 'una clave de API de OpenAI'
  B89_CRED_AWS_ACCESS_KEY_PAIR = 'claves de acceso de AWS'; B89_SECRET_DATABASE_CONNECTION = 'una cadena de conexión con contraseña'
  B89_SECRET_CREDENTIAL_ASSIGNMENT = 'una contraseña o secreto'; B89_PII_PERU_DNI_CONTEXTUAL = 'un DNI'
  B89_PII_PERU_RUC_CONTEXTUAL = 'un RUC'; B89_PII_EIGHT_DIGITS = 'datos sensibles'
  B89_DLP_EXACT_FILE_FINGERPRINT = 'un documento protegido'
}
$script:State = $null
$script:StateStamp = [DateTime]::MinValue
$script:Fingerprints = @{}
$script:ProtectedPaths = @{}

function Get-GuardSha256([byte[]] $Bytes) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
  finally { $sha.Dispose() }
}

function Get-GuardFileSha256([string] $Path) {
  $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
  finally { $sha.Dispose(); $stream.Dispose() }
}

function Get-GuardMasked([string] $Text) {
  if (-not $Text) { return '' }
  $clean = $Text -replace '[\x00-\x1F\x7F]', ' '
  if ($clean.Length -le 6) { return ([string][char]0x2022) * $clean.Length }
  $keep = [Math]::Min(4, [Math]::Floor($clean.Length / 4))
  $hidden = [Math]::Max(3, [Math]::Min(12, $clean.Length - $keep - 2))
  return $clean.Substring(0, $keep) + (([string][char]0x2022) * $hidden) + $clean.Substring($clean.Length - 2)
}

function Update-GuardState {
  $path = Join-Path $GuardRoot 'state.json'
  try { $stamp = [IO.File]::GetLastWriteTimeUtc($path) } catch { $script:State = $null; return }
  if ($stamp -eq $script:StateStamp -and $script:State) { return }
  try {
    $state = [IO.File]::ReadAllText($path) | ConvertFrom-Json
    $fingerprints = @{}; foreach ($hash in @($state.fingerprintsSha256)) { if ($hash) { $fingerprints[[string]$hash] = $true } }
    $paths = @{}; foreach ($hash in @($state.protectedPathsSha256)) { if ($hash) { $paths[[string]$hash] = $true } }
    $script:Fingerprints = $fingerprints
    $script:ProtectedPaths = $paths
    $script:State = $state
    $script:StateStamp = $stamp
  }
  catch { $script:State = $null }
}

function Test-GuardRuleEnabled([string] $RuleId) { return @($script:State.enabledRuleIds) -contains $RuleId }

# Primera regla activa que encuentra en el texto: @{ rule; excerpt } o $null.
function Find-GuardTextMatch([string] $Text) {
  if (-not $Text) { return $null }
  if ($Text.Length -gt 1MB) { $Text = $Text.Substring(0, 1MB) }
  foreach ($ruleId in $script:TextRules.Keys) {
    if (-not (Test-GuardRuleEnabled $ruleId)) { continue }
    $patterns = @($script:TextRules[$ruleId])
    $found = $null
    $all = $true
    foreach ($pattern in $patterns) {
      $match = [regex]::Match($Text, $pattern)
      if (-not $match.Success) { $all = $false; break }
      if (-not $found -or $patterns.Count -eq 1 -or $pattern -eq $patterns[-1]) { $found = $match }
    }
    if ($all -and $found) { return @{ rule = $ruleId; excerpt = '[' + (Get-GuardMasked $found.Value) + ']' } }
  }
  return $null
}

$script:TextExtensions = @('.txt', '.env', '.json', '.yml', '.yaml', '.xml', '.ini', '.cfg', '.conf', '.config', '.csv',
  '.ps1', '.py', '.js', '.ts', '.sh', '.sql', '.properties', '.pem', '.key', '.md', '.log', '.tf', '.tfvars', '')

function Find-GuardFileMatch([string] $Path) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
  $pathHash = Get-GuardSha256 ([Text.Encoding]::UTF8.GetBytes($Path.ToLowerInvariant()))
  if ($script:ProtectedPaths.ContainsKey($pathHash)) { return @{ rule = $null; path = $Path } }
  $item = [IO.FileInfo]::new($Path)
  if ($script:Fingerprints.Count -and $item.Length -le 512MB) {
    try { if ($script:Fingerprints.ContainsKey((Get-GuardFileSha256 $Path))) { return @{ rule = 'B89_DLP_EXACT_FILE_FINGERPRINT'; path = $Path } } } catch { }
  }
  # Un archivo de texto que el agente todavía no revisó: se leen sus primeros 2 MB.
  if ($item.Length -le 2MB -and $script:TextExtensions -contains $item.Extension.ToLowerInvariant()) {
    try {
      $found = Find-GuardTextMatch ([IO.File]::ReadAllText($Path))
      if ($found) { return @{ rule = $found.rule; path = $Path } }
    } catch { }
  }
  return $null
}

function Get-GuardSourceProcess {
  foreach ($window in @([RabbitDlp.Clipboard]::GetClipboardOwner(), [RabbitDlp.Clipboard]::GetForegroundWindow())) {
    if ($window -eq [IntPtr]::Zero) { continue }
    $processId = [uint32]0
    $null = [RabbitDlp.Clipboard]::GetWindowThreadProcessId($window, [ref]$processId)
    if ($processId -gt 0) {
      try { return (Get-Process -Id $processId -ErrorAction Stop).ProcessName + '.exe' } catch { }
    }
  }
  return ''
}

function Write-GuardNotice([hashtable] $Notice) {
  $spool = Join-Path $GuardRoot 'spool'
  $Notice['user_name'] = $env:USERDOMAIN + '\' + $env:USERNAME
  $Notice['at'] = [DateTime]::UtcNow.ToString('o')
  $target = Join-Path $spool ([guid]::NewGuid().ToString('N') + '.json')
  try {
    $stream = [IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
      $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Notice | ConvertTo-Json -Compress))
      $stream.Write($bytes, 0, $bytes.Length)
    }
    finally { $stream.Dispose() }
  }
  catch { }
}

$script:Tray = $null
function Show-GuardToast([string] $Title, [string] $Message) {
  try {
    if (-not $script:Tray) {
      $script:Tray = [Windows.Forms.NotifyIcon]::new()
      $script:Tray.Icon = [Drawing.SystemIcons]::Shield
      $script:Tray.Text = 'RabbitDLP de B89'
    }
    $script:Tray.Visible = $true
    $script:Tray.ShowBalloonTip(8000, $Title, $Message, [Windows.Forms.ToolTipIcon]::Warning)
  }
  catch { }
}

$lastSequence = [RabbitDlp.Clipboard]::GetClipboardSequenceNumber()
$lastStateCheck = [DateTime]::MinValue
try {
  while ($true) {
    Start-Sleep -Milliseconds $PollMilliseconds
    [Windows.Forms.Application]::DoEvents()
    if (([DateTime]::UtcNow - $lastStateCheck).TotalSeconds -ge 5) { Update-GuardState; $lastStateCheck = [DateTime]::UtcNow }
    if (-not $script:State) { continue }
    # La política apagó la zona: el agente quitará la tarea; mientras tanto no hace nada.
    if (-not $script:State.enabled) { continue }
    $sequence = [RabbitDlp.Clipboard]::GetClipboardSequenceNumber()
    if ($sequence -eq $lastSequence) { continue }
    $lastSequence = $sequence
    $block = [string]$script:State.action -ne 'alert'
    $process = Get-GuardSourceProcess
    $notice = $null
    try {
      if ([Windows.Forms.Clipboard]::ContainsFileDropList()) {
        foreach ($file in @([Windows.Forms.Clipboard]::GetFileDropList())) {
          $hit = Find-GuardFileMatch ([string]$file)
          if ($hit) {
            # Sin regla: la ruta figura entre los hallazgos del agente, que conoce la regla.
            $notice = @{ kind = 'file'; rule_id = [string]$hit.rule; file_path = [string]$hit.path }
            break
          }
        }
      }
      elseif ([Windows.Forms.Clipboard]::ContainsText()) {
        $hit = Find-GuardTextMatch ([Windows.Forms.Clipboard]::GetText())
        if ($hit) { $notice = @{ kind = 'text'; rule_id = $hit.rule; match_excerpt = $hit.excerpt } }
      }
    }
    catch { continue }
    if (-not $notice) { continue }
    $notice['process_name'] = $process
    $notice['action'] = if ($block) { 'blocked' } else { 'alerted' }
    if ($block) {
      try { [Windows.Forms.Clipboard]::Clear() } catch { }
      $lastSequence = [RabbitDlp.Clipboard]::GetClipboardSequenceNumber()
    }
    Write-GuardNotice $notice
    $what = if ($notice.kind -eq 'file') { 'El archivo «' + [IO.Path]::GetFileName($notice.file_path) + '» está protegido' }
            else { 'El texto contiene ' + [string]$script:RuleLabels[$notice.rule_id] }
    if ($block) { Show-GuardToast 'RabbitDLP bloqueó la copia' ($what + '. Se vació el portapapeles y se avisó a Seguridad.') }
    else { Show-GuardToast 'RabbitDLP registró la copia' ($what + '. Seguridad fue notificada.') }
  }
}
finally {
  if ($script:Tray) { $script:Tray.Visible = $false; $script:Tray.Dispose() }
  $mutex.ReleaseMutex(); $mutex.Dispose()
}
