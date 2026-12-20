# Cifrado de archivos sensibles en los puntos de salida del equipo (bin\rabbitdlp-protect.exe).
#
# config.json:
#   protect_mode       off (por defecto) | egress | all
#                        egress: USB y carpetas de egress_roots (OneDrive, recursos compartidos).
#                        all:    además, las carpetas vigiladas; lo adjuntado a un correo ya va cifrado.
#   protect_recipient  clave pública age1... La privada NUNCA se guarda en el equipo.
#   egress_roots       carpetas cuyo contenido sale del equipo.
#
# Solo se cifra lo que se crea, cambia o mueve con el agente en marcha. Un barrido no cifra archivos
# que ya estaban ahí: activar la función no puede volver ilegibles de golpe los archivos existentes.

# Datos de aplicaciones y repositorios: cifrarlos rompería programas. Solo limita el modo «all».
$script:RabbitDlpAtRestExclusions = '\\(AppData|ProgramData|Windows|Program Files|Program Files \(x86\)|\.git|\.ssh|node_modules|\$Recycle\.Bin|System Volume Information)\\'
# Reglas que solo alertan: por sí solas nunca cifran un archivo (pueden dar falsos positivos).
$script:RabbitDlpDetectOnlyRules = @('B89_SECRET_SHORT_PASSWORD')
$script:RabbitDlpRetryCodes = @('FILE_BUSY', 'FILE_CHANGED')

function Invoke-RabbitDlpProtectTool {
  # Devuelve el objeto JSON del módulo, o un fallo con código estable. Nunca lanza.
  param([Parameter(Mandatory = $true)][string[]] $Arguments)
  try {
    $line = @(& $script:Protection.exe @Arguments 2>$null) | Select-Object -Last 1
    $result = $line | ConvertFrom-Json -ErrorAction Stop
    if ($result -and $result.status) { return $result }
  }
  catch { }
  return [pscustomobject]@{ status = 'failed'; code = 'PROTECT_TOOL_FAILED' }
}

function Resolve-RabbitDlpEgressRoots {
  # «C:\Users\*\OneDrive*» se resuelve en cada equipo. Nunca una unidad entera, un perfil completo
  # ni carpetas del sistema: un error en la consola no puede cifrar Windows o un programa.
  param([AllowEmptyCollection()][string[]] $Patterns)
  $system = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:ProgramData) | Where-Object { $_ }
  $found = foreach ($pattern in @($Patterns | Where-Object { $_ })) {
    if ($pattern -notmatch '^[A-Za-z]:\\' -or $pattern -match '\\\.\.?(\\|$)|~\d') { continue }
    foreach ($item in @(Get-Item -Path $pattern -Force -ErrorAction SilentlyContinue)) {
      if (-not $item.PSIsContainer -or $item.LinkType) { continue }
      $path = $item.FullName.TrimEnd('\')
      if ($path -notmatch '^[A-Za-z]:\\.+' -or $path -match '^[A-Za-z]:\\Users(\\[^\\]+)?$|\\AppData(\\|$)') { continue }
      if (@($system | Where-Object { ($path + '\').StartsWith($_.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) }).Count) { continue }
      $path
    }
  }
  return @($found | Where-Object { $_ } | Sort-Object -Unique)
}

function Get-RabbitDlpProtectionConfig {
  # Une lo configurado al instalar con la política de la consola. Lo local manda: la consola puede
  # activar «egress», pero no apagar ni debilitar lo que un administrador fijó en el equipo.
  # La clave pública se fija con la primera que llega; después la consola no puede cambiarla, para
  # que quien tome la consola no pueda cifrar la flota con una clave suya.
  param([Parameter(Mandatory = $true)] $Config, $ConsolePolicy, [Parameter(Mandatory = $true)][string] $PinPath)
  $mode = if ($Config.protect_mode) { [string]$Config.protect_mode } else { 'off' }
  $roots = @($Config.egress_roots | Where-Object { $_ })
  $recipient = [string]$Config.protect_recipient
  $mismatch = $false
  if ($ConsolePolicy -and [string]$ConsolePolicy.mode -eq 'egress') {
    if ($mode -eq 'off') { $mode = 'egress' }
    $roots += @(Resolve-RabbitDlpEgressRoots -Patterns @($ConsolePolicy.egressRoots))
    $offered = [string]$ConsolePolicy.recipient
    if (-not $recipient -and (Test-Path -LiteralPath $PinPath -PathType Leaf)) { $recipient = [IO.File]::ReadAllText($PinPath).Trim() }
    if (-not $recipient -and $offered -match '^age1[0-9a-z]{58}$') {
      [IO.File]::WriteAllText($PinPath, $offered)
      $recipient = $offered
    }
    $mismatch = $recipient -cne $offered
  }
  return [pscustomobject]@{ protect_mode = $mode; protect_recipient = $recipient; egress_roots = @($roots | Select-Object -Unique); recipient_mismatch = $mismatch }
}

function Initialize-RabbitDlpProtection {
  # Una configuración incompleta deja el cifrado apagado y lo informa; no detiene la detección.
  param([Parameter(Mandatory = $true)] $Config, [Parameter(Mandatory = $true)][string] $ToolPath)
  $mode = if ($Config.protect_mode) { [string]$Config.protect_mode } else { 'off' }
  $script:Protection = @{
    mode = $mode; ready = $false; code = $null; exe = $ToolPath
    recipient = [string]$Config.protect_recipient
    egress = @($Config.egress_roots | Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath([string]$_).TrimEnd('\') + '\' })
    removable = @{}
  }
  if ($mode -eq 'off') { return }
  if ($mode -notin @('egress', 'all')) { $script:Protection.code = 'PROTECT_MODE_INVALID' }
  elseif (-not (Test-Path -LiteralPath $ToolPath -PathType Leaf)) { $script:Protection.code = 'PROTECT_TOOL_MISSING' }
  elseif (-not $script:Protection.recipient) { $script:Protection.code = 'RECIPIENT_MISSING' }
  else {
    $check = Invoke-RabbitDlpProtectTool -Arguments @('check', '--recipient', $script:Protection.recipient)
    if ($check.status -eq 'ok') { $script:Protection.ready = $true } else { $script:Protection.code = [string]$check.code }
  }
}

function Get-RabbitDlpProtectChannel {
  # removable | shared-folder | at-rest, o $null si el archivo está fuera del alcance.
  param([Parameter(Mandatory = $true)][string] $Path)
  if (-not $script:Protection -or -not $script:Protection.ready) { return $null }
  if ($script:Protection.removable.ContainsKey([IO.Path]::GetPathRoot($Path).ToUpperInvariant())) { return 'removable' }
  foreach ($root in $script:Protection.egress) {
    if ($Path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { return 'shared-folder' }
  }
  if ($script:Protection.mode -eq 'all' -and $Path -notmatch $script:RabbitDlpAtRestExclusions) { return 'at-rest' }
  return $null
}

function Test-RabbitDlpDocument {
  param([Parameter(Mandatory = $true)][string] $Path)
  $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
  # ZIP (también docx, xlsx y pptx), PDF, RAR, 7z u Office antiguo o con contraseña. Se mira la
  # cabecera y no la extensión.
  try { return ((@(1..4 | ForEach-Object { $stream.ReadByte() }) -join ',') -in @('80,75,3,4', '37,80,68,70', '82,97,114,33', '55,122,188,175', '208,207,17,224')) }
  finally { $stream.Dispose() }
}

function Export-RabbitDlpDocumentText {
  # Word, Excel, PowerPoint, PDF y ZIP están comprimidos: YARA-X no ve su contenido. El texto temporal
  # queda en la carpeta privada del agente y quien llama lo borra.
  param([Parameter(Mandatory = $true)][string] $Path, [Parameter(Mandatory = $true)][string] $DataRoot)
  $folder = Join-Path $DataRoot 'extract'
  $null = [IO.Directory]::CreateDirectory($folder)
  $output = Join-Path $folder ([guid]::NewGuid().ToString('N') + '.txt')
  $result = Invoke-RabbitDlpProtectTool -Arguments @('extract-text', '--in', $Path, '--out', $output)
  # Lo que nadie puede revisar también es una salida: se avisa, no se cifra.
  $script:RabbitDlpOpaqueCode = if ($result.opaque) { 'ARCHIVE_PARTLY_UNREADABLE' }
    elseif ($result.code -in @('DOCUMENT_ENCRYPTED', 'ARCHIVE_UNSUPPORTED')) { [string]$result.code }
    else { $null }
  if ($result.status -eq 'extracted') { return $output }
  Remove-Item -LiteralPath $output -Force -ErrorAction SilentlyContinue
  return $null
}

function Protect-RabbitDlpFile {
  param(
    [Parameter(Mandatory = $true)][string] $Path,
    [Parameter(Mandatory = $true)][string] $Sha256,
    [Parameter(Mandatory = $true)][string] $Channel
  )
  $arguments = @('protect', '--recipient', $script:Protection.recipient, '--expect-sha256', $Sha256, '--in', $Path)
  # En un USB se sobrescribe antes de borrar, para que no se recupere con un «undelete».
  if ($Channel -eq 'removable') { $arguments += '--wipe' }
  return Invoke-RabbitDlpProtectTool -Arguments $arguments
}

function Test-RabbitDlpRemovableDrive {
  # Memorias y también discos USB externos, que Windows presenta como discos fijos.
  param([Parameter(Mandatory = $true)][string] $Letter)
  $logical = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$($Letter):'" -ErrorAction SilentlyContinue
  if ($logical -and [int]$logical.DriveType -eq 2) { return $true }
  try { return [string](Get-Partition -DriveLetter $Letter -ErrorAction Stop | Get-Disk -ErrorAction Stop | Select-Object -First 1).BusType -eq 'USB' }
  catch { return $false }
}
