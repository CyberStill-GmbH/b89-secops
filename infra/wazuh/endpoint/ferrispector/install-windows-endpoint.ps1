[CmdletBinding()]
param(
  [Alias('FerrispectorPackage')]
  [string] $RabbitDlpPackage,

  [string] $ExpectedPackageSha256,

  [string] $WazuhManager,

  [ValidatePattern('^[A-Za-z0-9_.,-]{1,255}$')]
  [string] $WazuhAgentGroup = 'default',

  [string] $WazuhAgentName = $env:COMPUTERNAME,

  [string[]] $WatchRoot,

  [string] $DlpControlPlaneUrl,

  # Cifrado al salir del equipo (rabbitdlp-protect.ps1). Sin estos parámetros se conserva lo que
  # el equipo ya tenía; un equipo nuevo queda con el cifrado apagado.
  [ValidateSet('off', 'egress', 'all')]
  [string] $ProtectMode,

  [ValidatePattern('^age1[0-9a-z]{58}$')]
  [string] $ProtectRecipient,

  [string[]] $EgressRoot,

  [System.Security.SecureString] $RegistrationPassword,

  [string] $SetupConfigPath,

  [string] $ProgressFilePath,

  # Alcance de inspección (docs/33): volúmenes locales fijos (por defecto en la instalación de un
  # clic) o solo las carpetas aprobadas de -WatchRoot.
  [ValidateSet('fixed-volumes', 'folders')]
  [string] $ScopeMode = 'folders',

  [string[]] $ExcludePath,

  # Alias visible en la consola; el hostname real se envía igualmente.
  [string] $DisplayName
)

# Inno Setup is a 32-bit process: ShellExecuteEx on {sys}\...\powershell.exe is redirected to
# SysWOW64, so this script used to run as 32-bit PowerShell. That installed the engine under
# "Program Files (x86)" and registered the 32-bit host for the agent. Relaunch natively.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
  $nativePowerShell = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
  if (-not (Test-Path -LiteralPath $nativePowerShell -PathType Leaf)) {
    throw 'RabbitDLP necesita PowerShell de 64 bits y no lo encontró en este Windows.'
  }
  if ($RegistrationPassword -or @($WatchRoot).Count -gt 1 -or @($EgressRoot).Count -gt 1) {
    throw 'Ejecuta el instalador desde Windows PowerShell de 64 bits (no x86) para usar varias carpetas o una contraseña de registro.'
  }
  $forwarded = @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $PSCommandPath)
  foreach ($name in @('RabbitDlpPackage', 'ExpectedPackageSha256', 'WazuhManager', 'WazuhAgentGroup', 'WazuhAgentName',
      'WatchRoot', 'DlpControlPlaneUrl', 'ProtectMode', 'ProtectRecipient', 'EgressRoot', 'SetupConfigPath', 'ProgressFilePath', 'ScopeMode', 'DisplayName')) {
    if ($PSBoundParameters.ContainsKey($name)) { $forwarded += @("-$name", [string](@($PSBoundParameters[$name])[0])) }
  }
  & $nativePowerShell @forwarded
  exit $LASTEXITCODE
}

$script:RabbitDlpSetupMode = [bool]$SetupConfigPath
$script:RabbitDlpConfigPath = $null
$script:RabbitDlpConfigBackupPath = $null
$script:RabbitDlpConfigWasWritten = $false
$script:RabbitDlpLegacyTaskPresent = $false
$script:RabbitDlpLegacyTaskWasRunning = $false
$script:RabbitDlpExistingTaskPresent = $false
$script:RabbitDlpExistingTaskWasRunning = $false
$script:RabbitDlpExistingTaskWasDisabled = $false
$script:RabbitDlpExistingTaskXml = $null
$script:RabbitDlpNewTaskCreated = $false
$script:RabbitDlpReleasePath = $null
$script:RabbitDlpReleaseWasCreated = $false
$script:RabbitDlpDataWasCreated = $false
$script:RabbitDlpWazuhConfigBackupPath = $null
$script:RabbitDlpWazuhConfigWasChanged = $false
$script:RabbitDlpWazuhWasRunning = $false
$script:RabbitDlpEnrollmentCompleted = $false
$script:RabbitDlpCommitted = $false
$script:RabbitDlpSecrets = @()
$script:RabbitDlpCurrentStage = 'Preparando los datos del asistente.'
$script:RabbitDlpMsiLogPath = $null
$script:RabbitDlpEnrollmentStdOutPath = $null
$script:RabbitDlpEnrollmentStdErrPath = $null
$script:RabbitDlpRestoreToolsBackups = @{}
$script:RabbitDlpRestoreToolsCreated = @{}
$script:RabbitDlpStagePath = $null
$script:RabbitDlpPreserveTemporaryRoot = $false
$script:RabbitDlpPreserveDataRoot = $false
$script:RabbitDlpRestartRequired = $false
$script:RabbitDlpFailureExitCode = 10
$script:RabbitDlpPreviousLimits = @{}
$script:RabbitDlpPackagesByArchitecture = @{}
$script:RabbitDlpWazuhInstalledNow = $false
$script:RabbitDlpCloudWazuhManagers = @()
$script:RabbitDlpWazuhPending = $null
$script:RabbitDlpWazuhEnrolledGroup = $null
$script:RabbitDlpExistingWazuhManagers = @()
$script:RabbitDlpNewCredential = $null
$script:RabbitDlpEnrolledUrl = $null
$temporaryRoot = $null

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Write-RabbitDlpProgress {
  param(
    [Parameter(Mandatory = $true)][ValidateRange(1, 7)][int] $Step,
    [Parameter(Mandatory = $true)][ValidateRange(0, 100)][int] $Percent,
    [Parameter(Mandatory = $true)][string] $Message
  )
  $script:RabbitDlpCurrentStage = $Message
  $script:RabbitDlpFailureExitCode = switch ($Step) {
    1 { 10 }
    2 { 20 }
    3 { 30 }
    4 { 40 }
    5 { 50 }
    6 { 60 }
    default { 70 }
  }
  if (-not $ProgressFilePath) { return }
  $progressTemp = $ProgressFilePath + '.tmp'
  try {
    [IO.File]::WriteAllText($progressTemp, "$Step|$Percent|$Message", [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $progressTemp -Destination $ProgressFilePath -Force
  }
  catch { }
}

function Write-RabbitDlpFailure {
  param(
    [Parameter(Mandatory = $true)]$Failure,
    [string]$RollbackError
  )

  $message = 'Etapa: ' + $script:RabbitDlpCurrentStage + [Environment]::NewLine + [string]$Failure.Exception.Message
  if ($RollbackError) { $message += [Environment]::NewLine + 'No se pudo revertir completamente: ' + $RollbackError }
  if ($script:RabbitDlpEnrollmentCompleted) {
    $message += [Environment]::NewLine + 'No se pudo retirar el equipo de la consola: revócalo en DLP de endpoints antes de volver a intentarlo.'
  }
  foreach ($secret in $script:RabbitDlpSecrets) {
    if ($secret) { $message = $message.Replace($secret, '[secreto oculto]') }
  }

  $diagnosticDirectory = Join-Path $env:ProgramData 'B89\RabbitDLP\Logs'
  $diagnosticErrorPath = Join-Path $diagnosticDirectory 'install-last-error.txt'
  $diagnosticMsiPath = Join-Path $diagnosticDirectory 'wazuh-agent-install.log'
  try {
    New-Item -ItemType Directory -Path $diagnosticDirectory -Force | Out-Null
    & icacls.exe $diagnosticDirectory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Windows no pudo restringir los permisos de los diagnósticos.' }
    if ($script:RabbitDlpMsiLogPath -and (Test-Path -LiteralPath $script:RabbitDlpMsiLogPath -PathType Leaf)) {
      Copy-Item -LiteralPath $script:RabbitDlpMsiLogPath -Destination $diagnosticMsiPath -Force
      $matches = Get-Content -LiteralPath $script:RabbitDlpMsiLogPath -Tail 1200 |
        Select-String -Pattern '(?i)(error|failed|failure|return value 3|1603|access is denied)' |
        Select-Object -Last 10
      if ($matches) {
        $logExcerpt = @($matches | ForEach-Object { $_.Line })
        foreach ($secret in $script:RabbitDlpSecrets) {
          if ($secret) { $logExcerpt = @($logExcerpt | ForEach-Object { $_.Replace($secret, '[secreto oculto]') }) }
        }
        $message += [Environment]::NewLine + [Environment]::NewLine + 'Líneas relevantes del registro MSI:' +
          [Environment]::NewLine + ($logExcerpt -join [Environment]::NewLine)
      }
      $message += [Environment]::NewLine + [Environment]::NewLine + 'Registro MSI completo: ' + $diagnosticMsiPath
    }
    $enrollmentLogSources = @($script:RabbitDlpEnrollmentStdOutPath, $script:RabbitDlpEnrollmentStdErrPath)
    $enrollmentLogNames = @('wazuh-agent-auth.stdout.log', 'wazuh-agent-auth.stderr.log')
    $enrollmentLines = @()
    for ($index = 0; $index -lt $enrollmentLogSources.Count; $index++) {
      $sourcePath = $enrollmentLogSources[$index]
      if ($sourcePath -and (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
        $destinationPath = Join-Path $diagnosticDirectory $enrollmentLogNames[$index]
        Copy-Item -LiteralPath $sourcePath -Destination $destinationPath -Force
        $enrollmentLines += Get-Content -LiteralPath $sourcePath -Tail 60
      }
    }
    if ($enrollmentLines.Count -gt 0) {
      foreach ($secret in $script:RabbitDlpSecrets) {
        if ($secret) { $enrollmentLines = @($enrollmentLines | ForEach-Object { ([string]$_).Replace($secret, '[secreto oculto]') }) }
      }
      $message += [Environment]::NewLine + [Environment]::NewLine + 'Salida del registro de Wazuh:' +
        [Environment]::NewLine + ($enrollmentLines -join [Environment]::NewLine)
    }
    if ($script:RabbitDlpCurrentStage -match '(?i)wazuh|agente') {
      $wazuhLogPath = 'C:\Program Files (x86)\ossec-agent\ossec.log'
      if (Test-Path -LiteralPath $wazuhLogPath -PathType Leaf) {
        try {
          $wazuhMatches = Get-Content -LiteralPath $wazuhLogPath -Tail 400 -ErrorAction Stop |
            Select-String -Pattern '(?i)(authd|invalid password|no authentication password|requesting a key|waiting for server reply|unable to add agent|authentication error|connected to|error|failed)' |
            Select-Object -Last 12
          if ($wazuhMatches) {
            $wazuhExcerpt = @($wazuhMatches | ForEach-Object { $_.Line })
            foreach ($secret in $script:RabbitDlpSecrets) {
              if ($secret) { $wazuhExcerpt = @($wazuhExcerpt | ForEach-Object { $_.Replace($secret, '[secreto oculto]') }) }
            }
            $message += [Environment]::NewLine + [Environment]::NewLine + 'Líneas relevantes del registro del agente Wazuh:' +
              [Environment]::NewLine + ($wazuhExcerpt -join [Environment]::NewLine)
          }
        }
        catch { }
      }
      $message += [Environment]::NewLine + 'Registro del agente Wazuh: ' + $wazuhLogPath
    }
    $message += [Environment]::NewLine + 'Diagnóstico: ' + $diagnosticErrorPath
    [IO.File]::WriteAllText($diagnosticErrorPath, $message, [Text.UTF8Encoding]::new($false))
  }
  catch {
    $message += [Environment]::NewLine + 'No se pudo guardar el diagnóstico persistente: ' + $_.Exception.Message
  }

  if ($ProgressFilePath) {
    try {
      [IO.File]::WriteAllText(($ProgressFilePath + '.error'), $message, [Text.UTF8Encoding]::new($false))
    }
    catch { }
  }
}

function Invoke-RabbitDlpRollbackStep {
  param(
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][scriptblock]$Action,
    [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.Generic.List[string]]$Failures
  )
  try { & $Action; return $true }
  catch {
    [void]$Failures.Add("${Name}: $($_.Exception.Message)")
    return $false
  }
}

try {
if ($SetupConfigPath) {
  if (-not (Test-Path -LiteralPath $SetupConfigPath -PathType Leaf)) { throw 'Faltan los datos del asistente de RabbitDLP.' }
  $setup = Get-Content -LiteralPath $SetupConfigPath -Raw | ConvertFrom-Json -ErrorAction Stop
  $RabbitDlpPackage = [string]$setup.packagePath
  $ExpectedPackageSha256 = [string]$setup.packageSha256
  # Instalador único de Windows: una carga útil verificada por arquitectura; se elige la nativa.
  $script:RabbitDlpPackagesByArchitecture = @{}
  if ($setup.packages) {
    foreach ($candidate in @($setup.packages)) {
      $script:RabbitDlpPackagesByArchitecture[[string]$candidate.architecture] = @{ Path = [string]$candidate.path; Sha256 = [string]$candidate.sha256 }
    }
  }
  if ([string]$setup.scopeMode -in @('fixed-volumes', 'folders')) { $ScopeMode = [string]$setup.scopeMode }
  if ($setup.excludePaths) { $ExcludePath = @($setup.excludePaths | ForEach-Object { [string]$_ }) }
  $script:RabbitDlpPreviousLimits = @{}
  if ([string]$setup.scopeMode -eq 'keep') {
    # Reparación o actualización: las exclusiones y los límites no cambian.
    $previousPath = Join-Path $env:ProgramData 'B89\Ferrispector\config.json'
    try { $previous = Get-Content -LiteralPath $previousPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'No se pudo leer el alcance actual de RabbitDLP para conservarlo. Desinstala RabbitDLP y vuelve a instalarlo.' }
    # Desde 1.4.3 RabbitDLP inspecciona siempre todo el equipo: una instalación anterior limitada
    # a carpetas pasa a los discos locales fijos y conserva sus exclusiones y límites.
    $ScopeMode = 'fixed-volumes'; $WatchRoot = @()
    $ExcludePath = @($previous.exclude_paths | Where-Object { $_ } | ForEach-Object { [string]$_ })
    foreach ($limitName in @('max_file_bytes', 'max_files_per_cycle', 'file_pause_ms', 'approved_volumes')) {
      if ($null -ne $previous.$limitName) { $script:RabbitDlpPreviousLimits[$limitName] = $previous.$limitName }
    }
    $previous = $null
  }
  $DisplayName = [string]$setup.displayName
  $WazuhManager = [string]$setup.wazuhManager
  $WazuhAgentGroup = [string]$setup.wazuhAgentGroup
  $WazuhAgentName = if ([string]::IsNullOrWhiteSpace([string]$setup.wazuhAgentName)) { $env:COMPUTERNAME } else { [string]$setup.wazuhAgentName }
  $WatchRoot = @($setup.watchRoots | ForEach-Object { [string]$_ })
  $DlpControlPlaneUrl = [string]$setup.dlpControlPlaneUrl
  $DlpEnrollmentToken = ([string]$setup.dlpEnrollmentToken).Trim()
  if ($DlpEnrollmentToken) { $script:RabbitDlpSecrets += $DlpEnrollmentToken }
  # Reparación: la autorización no se consume, pero se consulta para recibir los datos de Wazuh.
  $script:ProvisioningCheckToken = [string]$setup.provisioningCheckToken
  if ($script:ProvisioningCheckToken) { $script:RabbitDlpSecrets += $script:ProvisioningCheckToken }
  if ($setup.wazuhRegistrationPassword) {
    $script:RabbitDlpSecrets += [string]$setup.wazuhRegistrationPassword
    $RegistrationPassword = ConvertTo-SecureString -String ([string]$setup.wazuhRegistrationPassword) -AsPlainText -Force
  }
  Remove-Item -LiteralPath $SetupConfigPath -Force
  $setup = $null
}

function Assert-Administrator {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = [Security.Principal.WindowsPrincipal]::new($identity)
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this installer from an elevated PowerShell session.'
  }
}

function Set-PrivateAcl {
  param([Parameter(Mandatory = $true)][string] $Path)
  $item = Get-Item -LiteralPath $Path -Force
  # DACL nueva, no icacls /inheritance:r (que conserva las ACE explícitas que ya tenía el elemento).
  # SIDs, nunca nombres: «Administrators» se llama «Administradores», «Administrateurs»… según el
  # idioma de Windows (S-1-5-18 SYSTEM, S-1-5-32-544 Administradores). Tampoco Set-Acl: resuelve nombres
  # de cuenta y falla en un equipo del dominio que perdió la relación de confianza (Ferrispector cd8e0b8f).
  if ($item.PSIsContainer) {
    $security = New-Object Security.AccessControl.DirectorySecurity
    $inheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
  }
  else {
    $security = New-Object Security.AccessControl.FileSecurity
    $inheritance = [Security.AccessControl.InheritanceFlags]::None
  }
  $security.SetAccessRuleProtection($true, $false)
  foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
    $identity = New-Object Security.Principal.SecurityIdentifier $sid
    $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $identity, 'FullControl', $inheritance, 'None', 'Allow'))
  }
  try {
    if ($item.PSObject.Methods['SetAccessControl']) { $item.SetAccessControl($security) }
    else { [IO.FileSystemAclExtensions]::SetAccessControl($item, $security) }
  }
  catch { throw "Windows no pudo restringir los permisos de $Path ($($_.Exception.Message))." }
}

function Test-RabbitDlpTcpPort {
  param([Parameter(Mandatory = $true)][string]$HostName, [Parameter(Mandatory = $true)][int]$Port, [int]$TimeoutMilliseconds = 8000)
  $client = [Net.Sockets.TcpClient]::new()
  try { return ($client.ConnectAsync($HostName, $Port).Wait($TimeoutMilliseconds) -and $client.Connected) }
  catch { return $false }
  finally { $client.Dispose() }
}

function Assert-RabbitDlpWazuhReachable {
  param([Parameter(Mandatory = $true)][string]$AgentManager, [string]$ConsoleUrl, [int[]]$Ports = @(1515, 1514))
  $closed = @($Ports | Where-Object { -not (Test-RabbitDlpTcpPort -HostName $AgentManager -Port $_) })
  if ($closed.Count -eq 0) { return }
  $message = "Este equipo no puede conectarse al administrador Wazuh «$AgentManager» por TCP $($closed -join ' y '). No se modificó el equipo."
  # The console load balancer does not carry the agent ports. Only suggest an address that answers.
  $candidate = if ($ConsoleUrl) { 'agents.' + ([Uri]$ConsoleUrl).DnsSafeHost } else { '' }
  if ($candidate -and $candidate -ne $AgentManager -and
      @($Ports | Where-Object { -not (Test-RabbitDlpTcpPort -HostName $candidate -Port $_) }).Count -eq 0) {
    throw "$message La dirección «$candidate» sí responde: escríbela en «Administrador Wazuh» y vuelve a intentarlo."
  }
  throw "$message Comprueba la dirección (no es la URL de la consola) y que el firewall, la VPN o la red permitan TCP 1514 y 1515."
}

# Error body of a failed request. Windows PowerShell 5.1 leaves ErrorDetails empty when the answer is
# chunked (some proxies do it), so the response stream is the fallback.
function Get-RabbitDlpProblem {
  param([Parameter(Mandatory = $true)]$Failure)
  $body = if ($Failure.ErrorDetails) { [string]$Failure.ErrorDetails.Message } else { '' }
  if (-not $body -and $Failure.Exception -is [Net.WebException] -and $Failure.Exception.Response) {
    try {
      $stream = $Failure.Exception.Response.GetResponseStream()
      if ($stream.CanSeek) { $stream.Position = 0 }
      $body = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8).ReadToEnd()
    }
    catch { $body = '' }
  }
  if (-not $body) { return $null }
  try { return ($body | ConvertFrom-Json -ErrorAction Stop) } catch { return $null }
}

# Turns a failed console request into the action the operator can take. Never includes the key.
function Get-RabbitDlpConsoleFailure {
  param([Parameter(Mandatory = $true)]$Failure, [Parameter(Mandatory = $true)][string]$ConsoleUrl)
  $exception = $Failure.Exception
  while ($exception -and $exception -isnot [Net.WebException] -and $exception.InnerException) { $exception = $exception.InnerException }
  $response = if ($exception -is [Net.WebException]) { $exception.Response } else { $null }
  if ($response) {
    $status = [int]$response.StatusCode
    $problem = Get-RabbitDlpProblem -Failure $Failure
    $code = [string]$problem.code
    $reference = if ([string]$problem.correlationId -match '^[A-Za-z0-9-]{8,64}$') { " Referencia: $($problem.correlationId)." } else { '' }
    $text = if ($status -eq 404 -and $code -eq 'RESOURCE_UNAVAILABLE') {
      'La consola B89 rechazó la autorización de inscripción: es incorrecta, ya se usó o venció. Descarga un instalador nuevo en «DLP de endpoints → Instalar RabbitDLP».'
    }
    elseif ($status -eq 403) { "La consola $ConsoleUrl o un proxy intermedio bloqueó la solicitud (HTTP 403)." }
    elseif ($status -ge 500) { "La consola $ConsoleUrl no está disponible en este momento (HTTP $status). Inténtalo en unos minutos." }
    elseif ($code) { "La consola B89 rechazó los datos del equipo (HTTP $status, $code)." }
    else { "La dirección $ConsoleUrl respondió HTTP $status, pero no es la API de la consola B89. Copia la URL desde «Conectar un equipo»." }
    return $text + $reference
  }
  if ($exception -is [Net.WebException]) {
    switch ([string]$exception.Status) {
      'NameResolutionFailure' { return "No existe o no se puede resolver la dirección $ConsoleUrl. Copia la URL desde «Conectar un equipo» y revisa el DNS." }
      'TrustFailure' { return "Windows no confía en el certificado de $ConsoleUrl. Revisa la fecha y hora del equipo y si un proxy inspecciona HTTPS." }
      'SecureChannelFailure' { return "No se pudo establecer HTTPS con $ConsoleUrl. Revisa el proxy y la compatibilidad con TLS 1.2." }
    }
  }
  return "No se pudo conectar con la consola $ConsoleUrl por HTTPS: $($exception.Message)"
}

# Read-only probe: without a credential the B89 API answers 404 RESOURCE_UNAVAILABLE. It proves DNS,
# TLS, proxy and routing without spending the one-time key.
function Assert-RabbitDlpConsoleReachable {
  param([Parameter(Mandatory = $true)][string]$ConsoleUrl)
  $base = $ConsoleUrl.TrimEnd('/')
  try { Invoke-RestMethod -Method Get -Uri ($base + '/api/dlp/agent/policy') -TimeoutSec 20 | Out-Null }
  catch {
    if ([string](Get-RabbitDlpProblem -Failure $_).code -eq 'RESOURCE_UNAVAILABLE') { return }
    throw ((Get-RabbitDlpConsoleFailure -Failure $_ -ConsoleUrl $base) + ' No se modificó el equipo.')
  }
  throw "La dirección $base respondió, pero no es la API de la consola B89. Copia la URL desde «Conectar un equipo». No se modificó el equipo."
}

# Spends the one-time key. Not retried: if the answer is lost the key may already be used.
function Invoke-RabbitDlpEnrollment {
  param([Parameter(Mandatory = $true)][string]$ConsoleUrl, [Parameter(Mandatory = $true)][string]$EnrollmentToken, [Parameter(Mandatory = $true)][string]$AgentId)
  $base = $ConsoleUrl.TrimEnd('/')
  try {
    $result = Invoke-RestMethod -Method Post -Uri ($base + '/api/dlp/agent/enroll') -Headers @{ Authorization = "Bearer $EnrollmentToken" } `
      -ContentType 'application/json' -Body (@{ hostname = $env:COMPUTERNAME; agentId = $AgentId } | ConvertTo-Json -Compress) -TimeoutSec 20
  }
  catch { throw (Get-RabbitDlpConsoleFailure -Failure $_ -ConsoleUrl $base) }
  if (-not $result.endpointId -or $result.endpointCredential -notmatch '^[A-Za-z0-9_-]{40,64}$') {
    throw 'La consola B89 no devolvió una credencial válida. Revoca el equipo en DLP de endpoints y crea una clave nueva.'
  }
  return $result
}

function Get-WazuhEnrollmentFailure {
  param([AllowEmptyString()][string]$Output, [int]$ExitCode)
  if ($Output -match '(?i)invalid password') { return 'Wazuh rechazó la contraseña de registro. Vuelve a ejecutar el asistente y escribe la contraseña vigente.' }
  if ($Output -match '(?i)duplicate agent name') { return "Ya existe en Wazuh un agente llamado «$WazuhAgentName». Elimínalo en la consola o indica otro nombre para este equipo." }
  if ($Output -match '(?i)invalid group') { return "El grupo Wazuh «$WazuhAgentGroup» no existe. Usa default o crea primero el grupo." }
  if ($Output -match '(?i)version') { return 'El administrador Wazuh rechazó la versión del agente. Comparte este diagnóstico con Plataforma.' }
  if ($Output -match '(?i)unable to connect') { return 'El agente Wazuh no pudo conectarse al administrador por TCP 1515. Revisa el firewall o la VPN.' }
  return "agent-auth.exe terminó con código $ExitCode. Revisa la salida del registro de Wazuh."
}

# An agent that never enrolled keeps the address of the failed attempt. Correcting it is safe; an
# agent already enrolled in another manager is never re-pointed.
function Get-WazuhConfigWithManager {
  param([Parameter(Mandatory = $true)][string]$Configuration, [Parameter(Mandatory = $true)][string]$AgentManager)
  $addresses = [regex]::Matches($Configuration, '<address>\s*([^<]*?)\s*</address>')
  if ($addresses.Count -ne 1) { throw 'El ossec.conf de Wazuh no tiene una única dirección de administrador; corrígelo antes de instalar RabbitDLP.' }
  return $Configuration.Remove($addresses[0].Index, $addresses[0].Length).Insert($addresses[0].Index, "<address>$AgentManager</address>")
}

function Test-WazuhAgentEnrolled {
  $keys = Get-Item -LiteralPath 'C:\Program Files (x86)\ossec-agent\client.keys' -ErrorAction SilentlyContinue
  return [bool]($keys -and $keys.Length -gt 0 -and (Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue))
}

function Get-WindowsArchitecture {
  $nativeArchitecture = (Get-CimInstance -ClassName Win32_Processor | Select-Object -First 1 -ExpandProperty Architecture)
  if ($nativeArchitecture -eq 12) { return 'arm64' }
  if ($nativeArchitecture -eq 9) { return 'x64' }
  throw "Unsupported Windows architecture code '$nativeArchitecture'; only x64 and ARM64 are packaged."
}

function Test-RabbitDlpWindowsPreflight {
  param([Parameter(Mandatory = $true)][string]$PackagePath)
  if ($PSVersionTable.PSVersion.Major -notin @(5, 7) -or
      ($PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -lt 1)) {
    throw 'RabbitDLP requiere Windows PowerShell 5.1 o PowerShell 7; vuelve a ejecutar el instalador con una versión compatible.'
  }
  $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
  $null = Get-WindowsArchitecture
  $build = [int]$operatingSystem.BuildNumber
  if ([int]$operatingSystem.ProductType -eq 1 -and $build -lt 19045) {
    throw 'RabbitDLP requiere Windows 10 22H2 o posterior (build 19045); actualiza Windows antes de instalar.'
  }
  if ([int]$operatingSystem.ProductType -ne 1 -and $build -lt 17763) {
    throw 'RabbitDLP requiere Windows Server 2019 o posterior; actualiza Windows antes de instalar.'
  }
  if ((Get-Date).Year -lt 2020 -or (Get-Date).Year -gt 2100) {
    throw 'La fecha/hora del sistema parece incorrecta; corrígela antes de validar TLS y firmas.'
  }
  $pendingReboot = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
  try {
    $pendingOperations = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations
    if ($pendingOperations) { $pendingReboot = $true }
  }
  catch { }
  if ($pendingReboot) { throw 'Windows tiene un reinicio pendiente. Reinicia el equipo y vuelve a ejecutar el instalador.' }

  $requiredBytes = ([IO.FileInfo]$PackagePath).Length * 2 + 128MB
  foreach ($path in @([Environment]::GetFolderPath('ProgramFiles'), $env:ProgramData)) {
    $driveRoot = [IO.Path]::GetPathRoot($path)
    $drive = [IO.DriveInfo]::new($driveRoot)
    if (-not $drive.IsReady -or $drive.AvailableFreeSpace -lt $requiredBytes) {
      throw "Espacio insuficiente en ${driveRoot}: hay $($drive.AvailableFreeSpace) bytes libres y se requieren $requiredBytes para instalar y recuperar."
    }
  }

  $policies = Get-ExecutionPolicy -List
  $restrictivePolicy = @($policies | Where-Object { $_.Scope -in @('MachinePolicy', 'UserPolicy') -and $_.ExecutionPolicy -eq 'AllSigned' })
  if ($restrictivePolicy.Count -gt 0) {
    $signature = Get-AuthenticodeSignature -LiteralPath $PSCommandPath
    if ($signature.Status -ne 'Valid') {
      throw 'La directiva corporativa exige scripts firmados y el script RabbitDLP no tiene una firma válida. Usa un paquete firmado por B89; no cambies la directiva.'
    }
  }
}

function Test-WindowsCloudFilesDirectory {
  param([Parameter(Mandatory = $true)][string]$Path)

  $fsutilPath = Join-Path $env:SystemRoot 'System32\fsutil.exe'
  if (-not (Test-Path -LiteralPath $fsutilPath -PathType Leaf)) { return $false }
  $reparseOutput = & $fsutilPath reparsepoint query $Path 2>$null
  if ($LASTEXITCODE -ne 0) { return $false }
  $tagMatches = [regex]::Matches(($reparseOutput -join [Environment]::NewLine), '(?i)0x[0-9a-f]{8}')
  foreach ($tagMatch in $tagMatches) {
    if ($tagMatch.Value -match '(?i)^0x9000[0-9a-f]01a$') { return $true }
  }
  return $false
}

function Add-WazuhFerrispectorLocalfile {
  $agentConfig = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
  if (-not (Test-Path -LiteralPath $agentConfig -PathType Leaf)) { throw 'Wazuh ossec.conf is missing after enrollment.' }
  $eventsLocation = Join-Path $env:ProgramData 'B89\Ferrispector\events.jsonl'
  $eventsLocation = [Security.SecurityElement]::Escape([IO.Path]::GetFullPath($eventsLocation))
  $current = Get-Content -LiteralPath $agentConfig -Raw
  $begin = '<!-- B89:FERRISPECTOR:BEGIN -->'
  $end = '<!-- B89:FERRISPECTOR:END -->'
  $block = @'
  <!-- B89:FERRISPECTOR:BEGIN -->
  <localfile>
    <location>__B89_FERRISPECTOR_EVENT_PATH__</location>
    <log_format>json</log_format>
  </localfile>
  <!-- B89:FERRISPECTOR:END -->
'@
  $block = $block.Replace('__B89_FERRISPECTOR_EVENT_PATH__', $eventsLocation)
  $pattern = '(?s)' + [regex]::Escape($begin) + '.*?' + [regex]::Escape($end)
  $existingBlock = [regex]::Match($current, $pattern)
  if ($existingBlock.Success) {
    $updated = $current.Remove($existingBlock.Index, $existingBlock.Length).Insert($existingBlock.Index, $block.TrimEnd())
  }
  elseif ($current -match '</ossec_config>') {
    $updated = $current.Replace('</ossec_config>', ($block + "`r`n</ossec_config>"))
  }
  else { throw 'Wazuh ossec.conf has no closing </ossec_config> element.' }
  if ($updated -cne $current) {
    [IO.File]::WriteAllText($agentConfig, $updated, [Text.UTF8Encoding]::new($false))
    return $true
  }
  return $false
}

function Set-WazuhRegistrationPassword {
  param([Parameter(Mandatory = $true)][string]$AgentHome)

  $passwordPath = Join-Path $AgentHome 'authd.pass'
  if (-not $RegistrationPassword) {
    if (Test-Path -LiteralPath $passwordPath -PathType Leaf) { return }
    throw 'El agente Wazuh aún no está registrado y la consola B89 no entregó su contraseña de registro. Descarga RabbitDLP de nuevo desde la consola B89 («DLP de endpoints» → «Descargar RabbitDLP»); no se modificó el equipo.'
  }
  $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($RegistrationPassword)
  try {
    $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    [IO.File]::WriteAllText($passwordPath, $plainPassword, [Text.Encoding]::ASCII)
    Set-PrivateAcl -Path $passwordPath
  }
  finally {
    if ($plainPassword) { $plainPassword = $null }
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
  }
}

function Wait-WazuhEnrollment {
  param([Parameter(Mandatory = $true)][string]$AgentHome, [int] $Seconds = 60)

  $clientKeyPath = Join-Path $AgentHome 'client.keys'
  $enrollmentDeadline = [DateTime]::UtcNow.AddSeconds($Seconds)
  while (-not (Test-Path -LiteralPath $clientKeyPath -PathType Leaf) -and [DateTime]::UtcNow -lt $enrollmentDeadline) {
    Start-Sleep -Seconds 2
    $agentService = Get-Service -Name 'WazuhSvc' -ErrorAction Stop
    if ($agentService.Status -ne 'Running') {
      throw 'El servicio Wazuh se detuvo durante el registro del agente.'
    }
  }
  if (-not (Test-Path -LiteralPath $clientKeyPath -PathType Leaf) -or (Get-Item -LiteralPath $clientKeyPath).Length -eq 0) {
    throw 'Wazuh no registró el agente en 60 segundos. Comprueba que el administrador público acepte TCP 1515 (registro) y TCP 1514 (datos), que authd esté habilitado, que la contraseña coincida y que el grupo seleccionado exista en Wazuh. El detalle del agente está en C:\Program Files (x86)\ossec-agent\ossec.log.'
  }
}

function Invoke-WazuhAgentEnrollment {
  param(
    [Parameter(Mandatory = $true)][string]$AgentHome,
    [Parameter(Mandatory = $true)][string]$AgentManager
  )

  $agentAuthPath = Join-Path $AgentHome 'agent-auth.exe'
  if (-not (Test-Path -LiteralPath $agentAuthPath -PathType Leaf)) {
    throw 'No se encontró agent-auth.exe en el paquete de Wazuh; no se puede registrar el agente.'
  }
  if (-not $temporaryRoot -or -not (Test-Path -LiteralPath $temporaryRoot -PathType Container)) {
    throw 'No existe el directorio temporal protegido para registrar Wazuh.'
  }
  $script:RabbitDlpEnrollmentStdOutPath = Join-Path $temporaryRoot 'wazuh-agent-auth.stdout.log'
  $script:RabbitDlpEnrollmentStdErrPath = Join-Path $temporaryRoot 'wazuh-agent-auth.stderr.log'
  $clientKeyPath = Join-Path $AgentHome 'client.keys'
  # Primero los administradores que responden en TCP 1515; los demás se intentan al final.
  $candidates = @(Get-WazuhManagerCandidates -AgentManager $AgentManager)
  $reachable = @($candidates | Where-Object { Test-WazuhPort -Address $_ -Port 1515 })
  $ordered = @($reachable) + @($candidates | Where-Object { $_ -notin $reachable })
  $lastError = 'ningún administrador Wazuh respondió en TCP 1515'
  $script:RabbitDlpWazuhEnrolledGroup = $null
  $groups = @(Get-WazuhGroupCandidates)
  $attempts = foreach ($group in $groups) { foreach ($candidate in $ordered) { [pscustomobject]@{ Manager = $candidate; Group = $group } } }
  foreach ($attempt in $attempts) {
    $candidate = $attempt.Manager
    $arguments = @('-m', $candidate, '-A', $WazuhAgentName, '-G', $attempt.Group) -join ' '
    $process = Start-Process -FilePath $agentAuthPath -ArgumentList $arguments -WorkingDirectory $AgentHome -RedirectStandardOutput $script:RabbitDlpEnrollmentStdOutPath -RedirectStandardError $script:RabbitDlpEnrollmentStdErrPath -PassThru -WindowStyle Hidden
    $null = $process.Handle  # sin el handle, PowerShell 5.1 devuelve ExitCode vacío
    if (-not $process.WaitForExit(30000)) {
      Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
      $lastError = "$candidate no respondió al registro en 30 segundos"
      continue
    }
    # La prueba del registro es la clave local, no el código de salida. Con código 0 Windows puede
    # terminar de escribir client.keys un instante después: se espera hasta 10 s antes de seguir.
    $deadline = (Get-Date).AddSeconds($(if ($process.ExitCode -eq 0) { 10 } else { 0 }))
    do {
      if ((Test-Path -LiteralPath $clientKeyPath -PathType Leaf) -and (Get-Item -LiteralPath $clientKeyPath).Length -gt 0) {
        $script:RabbitDlpWazuhEnrolledGroup = $attempt.Group
        return $candidate
      }
      if ((Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    } while ((Get-Date) -lt $deadline)
    $reason = @(Get-Content -LiteralPath $script:RabbitDlpEnrollmentStdOutPath, $script:RabbitDlpEnrollmentStdErrPath -ErrorAction SilentlyContinue |
        Where-Object { $_ -match 'ERROR' } | Select-Object -Last 1) -join ''
    $lastError = "agent-auth contra $candidate no obtuvo la clave ($(if ($reason) { $reason.Trim() } else { 'código ' + $process.ExitCode }))"
  }
  throw "El registro directo de Wazuh no terminó: $lastError."
}

# Administradores del agente: el indicado y los que entregó la consola B89 (agents.<host> y la IP
# pública), sin repetir. Wazuh conmuta solo entre ellos si uno no responde.
# Grupos a pedir, en orden: el indicado (parámetro o consola) o, si es 'default', el perfil DLP de
# Windows (DLP-WAZUH-GROUPS.md). Un grupo que no exista en el administrador hace fallar el registro,
# así que siempre se termina en 'default', que existe en todo administrador.
function Get-WazuhGroupCandidates {
  $preferred = if ($WazuhAgentGroup -and $WazuhAgentGroup -ne 'default') { @($WazuhAgentGroup) } else { @('windows-workstations,dlp-windows', 'dlp-windows') }
  @($preferred) + @('default') | Select-Object -Unique
}

function Get-WazuhManagerCandidates([string] $AgentManager) {
  $all = @($AgentManager) + @($script:RabbitDlpCloudWazuhManagers)
  # Al reparar la consola ya no entrega la lista (la autorización se usó): las direcciones que el
  # agente ya tenía se conservan si son del mismo administrador, para no perder la de respaldo.
  $existing = @($script:RabbitDlpExistingWazuhManagers)
  if (@($existing | Where-Object { $_ -in $all }).Count -gt 0) { $all = @($all) + $existing }
  $seen = @{}
  foreach ($entry in $all) {
    $value = ([string]$entry).Trim()
    if ($value -match '^[A-Za-z0-9.-]{1,253}$' -and -not $seen.ContainsKey($value.ToLowerInvariant())) {
      $seen[$value.ToLowerInvariant()] = $true
      $value
    }
  }
}

function Test-WazuhPort([string] $Address, [int] $Port) {
  $client = New-Object Net.Sockets.TcpClient
  try { return [bool]($client.ConnectAsync($Address, $Port).Wait(5000) -and $client.Connected) }
  catch { return $false }
  finally { $client.Close() }
}

# Deja en ossec.conf un <server> por administrador y el bloque <enrollment> con nombre, grupo y
# authd.pass: aunque el registro no termine durante la instalación, el agente se registra solo en
# cuanto llegue a cualquiera de ellos (Wazuh reintenta sin límite).
function Set-WazuhClientConfig {
  param([Parameter(Mandatory = $true)][string] $AgentHome, [Parameter(Mandatory = $true)][string] $AgentManager)
  $agentConfig = Join-Path $AgentHome 'ossec.conf'
  $current = Get-Content -LiteralPath $agentConfig -Raw
  $clientMatch = [regex]::Match($current, '(?s)<client>.*?</client>')
  if (-not $clientMatch.Success) { throw 'Wazuh ossec.conf has no <client> section.' }
  $client = $clientMatch.Value
  $servers = (@(Get-WazuhManagerCandidates -AgentManager $AgentManager) | ForEach-Object {
      "    <server>`r`n      <address>$_</address>`r`n      <port>1514</port>`r`n      <protocol>tcp</protocol>`r`n    </server>"
    }) -join "`r`n"
  $client = [regex]::Replace($client, '(?s)\s*<server>.*?</server>', '')
  $client = [regex]::Replace($client, '(?s)\s*<enrollment>.*?</enrollment>', '')
  $name = [Security.SecurityElement]::Escape($WazuhAgentName)
  # Para el registro automático solo un grupo comprobado: el que aceptó el administrador o 'default'.
  # Uno inexistente dejaría al agente reintentando sin fin.
  $group = [Security.SecurityElement]::Escape($(if ($script:RabbitDlpWazuhEnrolledGroup) { $script:RabbitDlpWazuhEnrolledGroup } else { 'default' }))
  $enrollment = "    <enrollment>`r`n      <enabled>yes</enabled>`r`n      <agent_name>$name</agent_name>`r`n      <groups>$group</groups>`r`n      <authorization_pass_path>authd.pass</authorization_pass_path>`r`n    </enrollment>"
  $client = "<client>`r`n" + $servers + "`r`n" + $enrollment + $client.Substring('<client>'.Length)
  $updated = $current.Remove($clientMatch.Index, $clientMatch.Length).Insert($clientMatch.Index, $client)
  if ($updated -ceq $current) { return $false }
  [IO.File]::WriteAllText($agentConfig, $updated, [Text.UTF8Encoding]::new($false))
  return $true
}

# El registro de Wazuh nunca deshace RabbitDLP: si el administrador tarda o no responde, el agente
# queda configurado (administradores, contraseña, servicio automático) y termina de registrarse
# solo. RabbitDLP protege el equipo desde ya y reporta a la consola B89 por HTTPS.
function Complete-WazuhEnrollment {
  param([Parameter(Mandatory = $true)][string] $AgentHome, [Parameter(Mandatory = $true)][string] $AgentManager)
  $script:RabbitDlpWazuhPending = $null
  try {
    Invoke-WazuhAgentEnrollment -AgentHome $AgentHome -AgentManager $AgentManager | Out-Null
    Set-WazuhClientConfig -AgentHome $AgentHome -AgentManager $AgentManager | Out-Null
  }
  catch { $script:RabbitDlpWazuhPending = $_.Exception.Message }
  Set-Service -Name 'WazuhSvc' -StartupType Automatic
  try { Start-Service -Name 'WazuhSvc' -ErrorAction Stop }
  catch { if (-not $script:RabbitDlpWazuhPending) { $script:RabbitDlpWazuhPending = $_.Exception.Message } }
  if (-not $script:RabbitDlpWazuhPending) {
    try { Wait-WazuhEnrollment -AgentHome $AgentHome -Seconds 20 } catch { $script:RabbitDlpWazuhPending = $_.Exception.Message }
  }
  if ($script:RabbitDlpWazuhPending) {
    Write-RabbitDlpProgress -Step 2 -Percent 26 -Message 'Wazuh terminará de registrarse solo en cuanto responda; RabbitDLP sigue con la instalación.'
    Write-Warning ('Registro de Wazuh pendiente (se completa solo): ' + $script:RabbitDlpWazuhPending)
  }
}

# El mismo administrador aunque uno esté escrito como IP y el otro como nombre
# (100.56.47.204 y agents.<host> son la misma EIP): se compara por las direcciones resueltas.
function Test-WazuhSameManager([string] $Configured, [string] $Wanted) {
  if ($Configured -ieq $Wanted) { return $true }
  try {
    $left = @([Net.Dns]::GetHostAddresses($Configured) | ForEach-Object { $_.ToString() })
    $right = @([Net.Dns]::GetHostAddresses($Wanted) | ForEach-Object { $_.ToString() })
    return @($left | Where-Object { $_ -in $right }).Count -gt 0
  }
  catch { return $false }
}

function Install-WazuhAgentIfMissing {
  param([Parameter(Mandatory = $true)][string] $AgentManager)

  $agentService = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
  $agentConfig = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
  if ($agentService) {
    if (-not (Test-Path -LiteralPath $agentConfig)) { throw 'WazuhSvc exists but its ossec.conf is missing.' }
    $configText = Get-Content -LiteralPath $agentConfig -Raw
    $agentHome = 'C:\Program Files (x86)\ossec-agent'
    $configuredManager = [regex]::Match($configText, '<server>\s*<address>\s*([^<\s]+)\s*</address>').Groups[1].Value
    if (-not (Test-WazuhSameManager $configuredManager $AgentManager)) {
      # Agente Wazuh de otro administrador: con los datos que entregó la consola B89 se apunta al
      # administrador de B89 y se vuelve a registrar; si algo falla, se restaura tal como estaba.
      if (-not $script:RabbitDlpCloudWazuhManager -or $script:RabbitDlpCloudWazuhManager -ne $AgentManager -or -not $script:RegistrationPassword) {
        throw "El agente Wazuh de este equipo apunta a otro administrador y la consola B89 no entregó los datos para cambiarlo; no se modificó el equipo."
      }
      Write-RabbitDlpProgress -Step 2 -Percent 20 -Message 'Conectando el agente Wazuh existente con B89.'
      $clientKeyPath = Join-Path $agentHome 'client.keys'
      $configBackup = [IO.File]::ReadAllBytes($agentConfig)
      $keysBackup = if (Test-Path -LiteralPath $clientKeyPath -PathType Leaf) { [IO.File]::ReadAllBytes($clientKeyPath) } else { $null }
      $wasRunning = $agentService.Status -eq 'Running'
      if ($wasRunning) { Stop-Service -Name 'WazuhSvc' -Force }
      try {
        Set-WazuhClientConfig -AgentHome $agentHome -AgentManager $AgentManager | Out-Null
        if (Test-Path -LiteralPath $clientKeyPath) { [IO.File]::WriteAllText($clientKeyPath, '') }
        Set-WazuhRegistrationPassword -AgentHome $agentHome
      }
      catch {
        Stop-Service -Name 'WazuhSvc' -Force -ErrorAction SilentlyContinue
        [IO.File]::WriteAllBytes($agentConfig, $configBackup)
        if ($null -ne $keysBackup) { [IO.File]::WriteAllBytes($clientKeyPath, $keysBackup) }
        if ($wasRunning) { Start-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue }
        throw
      }
      Complete-WazuhEnrollment -AgentHome $agentHome -AgentManager $AgentManager
      return
    }
    $clientKeyPath = Join-Path $agentHome 'client.keys'
    if (-not (Test-Path -LiteralPath $clientKeyPath -PathType Leaf) -or (Get-Item -LiteralPath $clientKeyPath).Length -eq 0) {
      Write-RabbitDlpProgress -Step 2 -Percent 22 -Message 'Reintentando el registro pendiente del agente Wazuh.'
      $wasRunning = $agentService.Status -eq 'Running'
      if ($wasRunning) { Stop-Service -Name 'WazuhSvc' -Force }
      try {
        Set-WazuhRegistrationPassword -AgentHome $agentHome
        Set-WazuhClientConfig -AgentHome $agentHome -AgentManager $AgentManager | Out-Null
      }
      catch {
        if ($wasRunning) { Start-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue }
        throw
      }
      Complete-WazuhEnrollment -AgentHome $agentHome -AgentManager $AgentManager
    }
    else {
      Write-RabbitDlpProgress -Step 2 -Percent 22 -Message 'Agente Wazuh existente: comprobando la conexión.'
      # Si el agente pierde su clave vuelve a registrarse solo con authd.pass: se deja la contraseña
      # vigente que entregó la consola (una antigua producía «Invalid password» en bucle).
      if ($RegistrationPassword) { Set-WazuhRegistrationPassword -AgentHome $agentHome }
      if (@($script:RabbitDlpCloudWazuhManagers).Count -gt 1 -and (Set-WazuhClientConfig -AgentHome $agentHome -AgentManager $AgentManager)) {
        Restart-Service -Name 'WazuhSvc' -Force -ErrorAction SilentlyContinue
      }
    }
    return
  }

  if (-not $RegistrationPassword -and $script:RabbitDlpSetupMode) {
    throw 'Este equipo no tiene el agente Wazuh y la consola B89 no entregó sus datos de registro. Pide a tu equipo de seguridad que revise la configuración de RabbitDLP en la consola; no se modificó el equipo.'
  }
  if (-not $RegistrationPassword) {
    $script:RegistrationPassword = Read-Host 'Wazuh enrollment password' -AsSecureString
  }
  if (-not $script:RegistrationPassword -or $script:RegistrationPassword.Length -eq 0) {
    throw 'A Wazuh enrollment password is required when installing a new Wazuh agent.'
  }

  $version = '4.14.8'  # igual que el administrador: Wazuh rechaza agentes más nuevos que él
  Write-RabbitDlpProgress -Step 2 -Percent 18 -Message 'Descargando el instalador oficial de Wazuh.'
  $msiPath = Join-Path ([IO.Path]::GetTempPath()) ("wazuh-agent-$version-1-$([guid]::NewGuid().ToString('N')).msi")
  $msiUrl = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$version-1.msi"
  $script:RabbitDlpMsiLogPath = $msiPath + '.log'
  try {
    # El MSI viaja dentro del instalador (verificado por SHA-256 al compilar): no depende de que el
    # equipo llegue a packages.wazuh.com. Sin él, se descarga con reintentos. La firma se verifica igual.
    $bundledMsi = Join-Path $PSScriptRoot "wazuh-agent-$version-1.msi"
    if (Test-Path -LiteralPath $bundledMsi -PathType Leaf) { Copy-Item -LiteralPath $bundledMsi -Destination $msiPath -Force }
    else {
      for ($attempt = 1; ; $attempt++) {
        try { Invoke-WebRequest -Uri $msiUrl -OutFile $msiPath -UseBasicParsing -TimeoutSec 180; break }
        catch { if ($attempt -ge 3) { throw }; Start-Sleep -Seconds (5 * $attempt) }
      }
    }
    Write-RabbitDlpProgress -Step 2 -Percent 21 -Message 'Verificando la firma digital de Wazuh.'
    $signature = Get-AuthenticodeSignature -LiteralPath $msiPath
    if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate) {
      throw "Wazuh MSI signature is not valid ($($signature.Status))."
    }
    $publisher = $signature.SignerCertificate.GetNameInfo(
      [Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
      $false
    )
    if (($publisher -replace '[^A-Za-z0-9]', '').ToLowerInvariant() -cne 'wazuhinc') {
      throw "Wazuh MSI signer is '$publisher'; expected 'Wazuh, Inc'."
    }
    $arguments = @(
      '/i', ('"' + $msiPath + '"'), '/qn', '/norestart', '/l*v', ('"' + $script:RabbitDlpMsiLogPath + '"'),
      ('WAZUH_MANAGER="' + $AgentManager + '"'),
      ('WAZUH_AGENT_GROUP="' + $WazuhAgentGroup + '"'),
      ('WAZUH_AGENT_NAME="' + $WazuhAgentName + '"')
    ) -join ' '
    $process = Start-Process -FilePath 'msiexec.exe' -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -notin @(0, 3010)) { throw "Wazuh MSI installation failed with exit code $($process.ExitCode)." }
    if ($process.ExitCode -eq 3010) { $script:RabbitDlpRestartRequired = $true }
    # Si un paso posterior falla, la reversión desinstala este agente (instalación atómica).
    $script:RabbitDlpWazuhInstalledNow = $true
  }
  finally {
    if (Test-Path -LiteralPath $msiPath) { Remove-Item -LiteralPath $msiPath -Force }
  }

  $agentService = Get-Service -Name 'WazuhSvc' -ErrorAction Stop
  $agentHome = 'C:\Program Files (x86)\ossec-agent'
  $wasRunning = $agentService.Status -eq 'Running'
  if ($wasRunning) { Stop-Service -Name 'WazuhSvc' -Force }
  Set-Service -Name 'WazuhSvc' -StartupType Automatic
  Write-RabbitDlpProgress -Step 2 -Percent 24 -Message 'Conectando el agente Wazuh con el administrador.'
  try {
    Set-WazuhRegistrationPassword -AgentHome $agentHome
    Set-WazuhClientConfig -AgentHome $agentHome -AgentManager $AgentManager | Out-Null
  }
  catch {
    if ($wasRunning) { Start-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue }
    throw
  }
  if (-not (Test-Path -LiteralPath (Join-Path $agentHome 'client.keys') -PathType Leaf) -or
      (Get-Item -LiteralPath (Join-Path $agentHome 'client.keys') -ErrorAction SilentlyContinue).Length -eq 0) {
    Complete-WazuhEnrollment -AgentHome $agentHome -AgentManager $AgentManager
  }
  else { Start-Service -Name 'WazuhSvc' }
  Write-Output "Installed Wazuh agent $version for $AgentManager in group $WazuhAgentGroup."
}

function Get-RabbitDlpChassisType {
  # SMBIOS System Enclosure (DSP0134 7.4.1) más el tipo de equipo de Windows. Una máquina virtual
  # se reconoce por fabricante o modelo. Sin señal concluyente: 'unknown'.
  try {
    $system = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $identity = (([string]$system.Manufacturer) + ' ' + ([string]$system.Model)).ToLowerInvariant()
    if ($identity -match 'virtual|vmware|virtualbox|qemu|kvm|xen|parallels|hyper-v|amazon ec2|google compute') { return 'virtual' }
    $types = @(Get-CimInstance -ClassName Win32_SystemEnclosure -ErrorAction Stop | ForEach-Object { $_.ChassisTypes } | Where-Object { $_ })
    foreach ($code in $types) {
      if ([int]$code -in @(8, 9, 10, 12, 14, 31, 32)) { return 'laptop' }
      if ([int]$code -in @(11, 30)) { return 'tablet' }
      if ([int]$code -in @(17, 23, 25, 28, 29)) { return 'server' }
      if ([int]$code -in @(3, 4, 5, 6, 7, 15, 16, 24, 35, 36)) { return 'desktop' }
    }
    switch ([int]$system.PCSystemType) {
      2 { return 'laptop' }
      1 { return 'desktop' }
      3 { return 'desktop' }
      4 { return 'server' }
      5 { return 'server' }
      7 { return 'server' }
    }
  }
  catch { }
  return 'unknown'
}

function Get-RabbitDlpDeviceFacts {
  param([Parameter(Mandatory = $true)][string] $Architecture)
  $facts = [ordered]@{ osFamily = 'windows'; architecture = $Architecture; chassisType = (Get-RabbitDlpChassisType) }
  try {
    $version = [string](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).Version
    if ($version -match '^[0-9.]{1,32}$') { $facts.osVersion = $version }
  }
  catch { }
  $alias = ([string]$DisplayName -replace '[\x00-\x1F\x7F<>]', '').Trim()
  if ($alias.Length -gt 64) { $alias = $alias.Substring(0, 64).Trim() }
  if ($alias) { $facts.displayName = $alias }
  return $facts
}

function Test-RabbitDlpProvisioning {
  # Comprueba la autorización de un solo uso sin consumirla, antes de tocar Wazuh, el motor o la
  # tarea: una autorización usada, vencida o cancelada deja el equipo exactamente como estaba.
  param([Parameter(Mandatory = $true)][Uri] $ControlPlane, [Parameter(Mandatory = $true)][string] $Token)
  $uri = $ControlPlane.AbsoluteUri.TrimEnd('/') + '/api/dlp/agent/provisioning/check'
  try {
    $answer = Invoke-RestMethod -Method Post -Uri $uri -Headers @{ Authorization = "Bearer $Token" } -UserAgent 'RabbitDLP-Setup/1.4 (Windows)' `
      -ContentType 'application/json' -Body '{}' -TimeoutSec 20
  }
  catch {
    $status = 0
    try { $status = [int]$_.Exception.Response.StatusCode } catch { }
    if ($status -in @(401, 403, 404)) {
      throw 'La autorización de este instalador ya se usó, venció o fue cancelada. Descarga un instalador nuevo desde «DLP de endpoints» en la consola B89; no se modificó el equipo.'
    }
    throw "No se pudo comprobar la autorización con la consola B89 ($($ControlPlane.Host)). Revisa la conexión HTTPS del equipo; no se modificó el equipo."
  }
  if ($answer.valid -ne $true) { throw 'La consola B89 no confirmó la autorización de este instalador; no se modificó el equipo.' }
  return $answer
}

function Use-RabbitDlpCloudWazuh {
  # Instalación de un clic (docs/33): la consola entrega con la clave vigente el administrador Wazuh
  # y la contraseña de registro; quien instala no escribe nada salvo el nombre del equipo. Un
  # administrador o una contraseña ya indicados (o un agente Wazuh existente) se respetan.
  param($Answer)
  $wazuh = $Answer.wazuh
  if (-not $wazuh) { return }
  $script:RabbitDlpCloudWazuhManager = [string]$wazuh.manager
  $script:RabbitDlpCloudWazuhManagers = @(@($wazuh.managers) + @([string]$wazuh.manager) | Where-Object { [string]$_ -match '^[A-Za-z0-9.-]{1,253}$' } | ForEach-Object { [string]$_ })
  if ([string]::IsNullOrWhiteSpace($script:WazuhManager) -and [string]$wazuh.manager -match '^[A-Za-z0-9.-]{1,253}$') {
    $script:WazuhManager = [string]$wazuh.manager
  }
  if (([string]::IsNullOrWhiteSpace($script:WazuhAgentGroup) -or $script:WazuhAgentGroup -eq 'default') -and [string]$wazuh.group -match '^[A-Za-z0-9_.,-]{1,255}$') {
    $script:WazuhAgentGroup = [string]$wazuh.group
  }
  if (-not $script:RegistrationPassword -and $wazuh.registrationPassword) {
    $script:RabbitDlpSecrets += [string]$wazuh.registrationPassword
    $script:RegistrationPassword = ConvertTo-SecureString -String ([string]$wazuh.registrationPassword) -AsPlainText -Force
  }
}

Assert-Administrator
if ([string]::IsNullOrWhiteSpace($WazuhAgentGroup)) { $WazuhAgentGroup = 'default' }
$script:RabbitDlpCloudProvisioned = [bool]($DlpControlPlaneUrl -and $DlpEnrollmentToken)
# Con aprovisionamiento desde la nube el administrador puede llegar de la consola (más abajo).
# Vacío es lo normal desde 1.4.4: el administrador llega de la consola B89 (también al reparar, con la
# autorización consultada sin consumir) o se toma del agente Wazuh ya instalado; se valida más abajo.
# Aquí solo se rechaza uno escrito a mano (/WAZUHMANAGER=) que no sea un host o una IPv4.
if (-not [string]::IsNullOrWhiteSpace($WazuhManager) -and $WazuhManager -notmatch '^[A-Za-z0-9.-]{1,253}$') {
  throw 'WazuhManager must be a host name or IPv4 address.'
}
Write-RabbitDlpProgress -Step 1 -Percent 5 -Message 'Verificando el paquete y la arquitectura de Windows.'
$architecture = Get-WindowsArchitecture
if ($script:RabbitDlpPackagesByArchitecture -and $script:RabbitDlpPackagesByArchitecture.Count -gt 0) {
  $selected = $script:RabbitDlpPackagesByArchitecture[$architecture]
  if (-not $selected) { throw "Este instalador no incluye RabbitDLP para Windows $architecture." }
  $RabbitDlpPackage = $selected.Path
  $ExpectedPackageSha256 = $selected.Sha256
}
if ($ExpectedPackageSha256 -notmatch '^[0-9a-fA-F]{64}$') { throw 'The embedded RabbitDLP package SHA-256 is invalid.' }
if (-not $RabbitDlpPackage) { throw 'The RabbitDLP package path is missing.' }
if ($WazuhAgentName -notmatch '^[A-Za-z0-9_.-]{1,128}$') { throw 'WazuhAgentName contains unsupported characters.' }
if ($ScopeMode -eq 'folders' -and (-not $WatchRoot -or $WatchRoot.Count -eq 0)) { throw 'Supply at least one explicitly approved local WatchRoot or use -ScopeMode fixed-volumes.' }
if ($ScopeMode -eq 'fixed-volumes') { $WatchRoot = @() }
foreach ($path in @($ExcludePath)) {
  if ($path -and ($path.StartsWith('\\') -or -not [IO.Path]::IsPathRooted($path))) { throw "Cada exclusión debe ser una ruta local absoluta: $path" }
}
foreach ($root in @($WatchRoot)) {
  if ($root.StartsWith('\\') -or -not [IO.Path]::IsPathRooted($root) -or -not (Test-Path -LiteralPath $root -PathType Container)) {
    throw "WatchRoot must be an existing local directory: $root"
  }
  $rootItem = Get-Item -LiteralPath $root -Force
  if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -and
      -not (Test-WindowsCloudFilesDirectory -Path $root)) {
    throw "La carpeta seleccionada es un enlace o punto de reanálisis no compatible: $root. Selecciona una carpeta normal o una carpeta local de Cloud Files."
  }
}

$packagePath = [IO.Path]::GetFullPath($RabbitDlpPackage)
if (-not (Test-Path -LiteralPath $packagePath -PathType Leaf)) { throw 'Ferrispector package zip was not found.' }
$packageHash = (Get-FileHash -LiteralPath $packagePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($packageHash -ne $ExpectedPackageSha256.ToLowerInvariant()) { throw 'Ferrispector package SHA-256 does not match the independently supplied expected hash.' }
Test-RabbitDlpWindowsPreflight -PackagePath $packagePath
$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ("b89-ferrispector-install-" + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
  Set-PrivateAcl -Path $temporaryRoot
  Expand-Archive -LiteralPath $packagePath -DestinationPath $temporaryRoot
  $manifestPath = Join-Path $temporaryRoot 'manifest.json'
  if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'Ferrispector package is missing manifest.json.' }
  $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -ErrorAction Stop
  # Shared manifest contract (b89.rabbitdlp.package-manifest/1); same rules as package_contract.py.
  $contractPath = Join-Path $PSScriptRoot 'rabbitdlp-package-contract.ps1'
  if (-not (Test-Path -LiteralPath $contractPath -PathType Leaf)) { throw 'RabbitDLP installer is missing rabbitdlp-package-contract.ps1.' }
  . $contractPath
  Assert-RabbitDlpPackageManifest -Manifest $manifest -Architecture $architecture
  $sourceEngine = Join-Path $temporaryRoot 'bin\yr.exe'
  $sourceRules = Join-Path $temporaryRoot 'policy\dlp-rules.yarc'
  $sourceFingerprints = Join-Path $temporaryRoot 'policy\fingerprints.sha256'
  if (-not (Test-Path -LiteralPath $sourceEngine -PathType Leaf) -or -not (Test-Path -LiteralPath $sourceRules -PathType Leaf) -or
      -not (Test-Path -LiteralPath $sourceFingerprints -PathType Leaf)) {
    throw 'Ferrispector package must contain YARA-X, its DLP rules and a SHA-256 fingerprint catalog.'
  }
  foreach ($requiredScript in @('rabbitdlp-device-control.ps1', 'rabbitdlp-quarantine.ps1', 'rabbitdlp-protect.ps1', 'restore-quarantined-file.ps1')) {
    if (-not (Test-Path -LiteralPath (Join-Path $temporaryRoot $requiredScript) -PathType Leaf)) {
      throw "RabbitDLP package is missing $requiredScript. Build a current signed-off package."
    }
  }
  $engineHash = (Get-FileHash -LiteralPath $sourceEngine -Algorithm SHA256).Hash.ToLowerInvariant()
  $rulesHash = (Get-FileHash -LiteralPath $sourceRules -Algorithm SHA256).Hash.ToLowerInvariant()
  $fingerprintHash = (Get-FileHash -LiteralPath $sourceFingerprints -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($engineHash -ne $manifest.engineBinarySha256.ToLowerInvariant() -or $rulesHash -ne $manifest.rulesSha256.ToLowerInvariant() -or
      $fingerprintHash -ne $manifest.fingerprintCatalogSha256.ToLowerInvariant()) {
    throw 'Ferrispector package file hashes do not match the manifest.'
  }
  # Optional module: a package built without it still detects, but cannot encrypt.
  $sourceProtect = Join-Path $temporaryRoot 'bin\rabbitdlp-protect.exe'
  $packageCanProtect = Test-Path -LiteralPath $sourceProtect -PathType Leaf
  if ($packageCanProtect -and
      (Get-FileHash -LiteralPath $sourceProtect -Algorithm SHA256).Hash -ne [string]$manifest.protectBinarySha256) {
    throw 'RabbitDLP encryption module does not match the manifest.'
  }
  foreach ($line in (Get-Content -LiteralPath $sourceFingerprints)) {
    $value = $line.Trim()
    if ($value -and -not $value.StartsWith('#') -and $value -notmatch '^[0-9a-fA-F]{64}$') {
      throw 'Ferrispector fingerprint catalog contains an invalid entry.'
    }
  }
  $notices = Join-Path $temporaryRoot 'THIRD-PARTY-NOTICES.txt'
  if (-not (Test-Path -LiteralPath $notices -PathType Leaf) -or
      -not (Select-String -LiteralPath $notices -SimpleMatch 'YARA-X Authors' -Quiet)) {
    throw 'Ferrispector package is missing the upstream YARA-X license notice.'
  }
  Get-ChildItem -LiteralPath $temporaryRoot -Filter '*.ps1' -File -Recurse | Unblock-File

  # The one-time authorization is checked (not consumed) before anything on the endpoint changes.
  if ($DlpControlPlaneUrl -and $DlpEnrollmentToken) {
    Write-RabbitDlpProgress -Step 1 -Percent 10 -Message 'Comprobando la autorización con la consola B89.'
    $provisioning = Test-RabbitDlpProvisioning -ControlPlane ([Uri]$DlpControlPlaneUrl) -Token $DlpEnrollmentToken
    Use-RabbitDlpCloudWazuh -Answer $provisioning
    $provisioning = $null
  }
  elseif ($DlpControlPlaneUrl -and $script:ProvisioningCheckToken -match '^[0-9a-f]{64}$') {
    # Una autorización ya usada o vencida no impide reparar: el agente Wazuh inscrito se conserva.
    try {
      $provisioning = Test-RabbitDlpProvisioning -ControlPlane ([Uri]$DlpControlPlaneUrl) -Token $script:ProvisioningCheckToken
      Use-RabbitDlpCloudWazuh -Answer $provisioning
    }
    catch { }
    $provisioning = $null
  }
  $existingWazuhConfig = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
  if (Test-Path -LiteralPath $existingWazuhConfig -PathType Leaf) {
    $existingClient = [regex]::Match((Get-Content -LiteralPath $existingWazuhConfig -Raw), '(?s)<client>.*?</client>').Value
    $script:RabbitDlpExistingWazuhManagers = @([regex]::Matches($existingClient, '<address>\s*([A-Za-z0-9.-]{1,253})\s*</address>') | ForEach-Object { $_.Groups[1].Value })
  }
  if ([string]::IsNullOrWhiteSpace($WazuhManager) -and (Test-Path -LiteralPath $existingWazuhConfig -PathType Leaf)) {
    # Agente Wazuh ya instalado: conserva su administrador.
    $existingAddress = [regex]::Match((Get-Content -LiteralPath $existingWazuhConfig -Raw), '<address>\s*([A-Za-z0-9.-]{1,253})\s*</address>')
    if ($existingAddress.Success) { $WazuhManager = $existingAddress.Groups[1].Value }
  }
  if ($WazuhManager -notmatch '^[A-Za-z0-9.-]{1,253}$') {
    throw 'No se pudo obtener el administrador Wazuh de la consola B89. Pide a tu equipo de seguridad un instalador nuevo; no se modificó el equipo.'
  }

  # All package/configuration checks complete before changing the endpoint.
  Write-RabbitDlpProgress -Step 2 -Percent 14 -Message 'Preparando el agente Wazuh del equipo.'
  Install-WazuhAgentIfMissing -AgentManager $WazuhManager

  # Bind installation identity to the entire verified package so a wrapper,
  # installer, notice, or policy change always creates a distinct release.
  $releaseId = "yara-x-$($manifest.engineVersion)-$architecture-$($packageHash.Substring(0, 16))"
  # ProgramW6432 is the 64-bit Program Files even from a 32-bit host.
  $programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
  $installRoot = Join-Path $programFiles 'B89\RabbitDLP'
  $releasesRoot = Join-Path $installRoot 'releases'
  $releasePath = Join-Path $releasesRoot $releaseId
  $script:RabbitDlpReleasePath = $releasePath
  New-Item -ItemType Directory -Path $releasesRoot -Force | Out-Null
  if (-not (Test-Path -LiteralPath (Join-Path $releasePath 'manifest.json'))) {
    Write-RabbitDlpProgress -Step 3 -Percent 36 -Message 'Instalando el motor de detección y las reglas aprobadas.'
    $stagePath = Join-Path $releasesRoot ($releaseId + '.staging.' + [guid]::NewGuid().ToString('N'))
    $script:RabbitDlpStagePath = $stagePath
    if (Test-Path -LiteralPath $stagePath) { Remove-Item -LiteralPath $stagePath -Recurse -Force }
    New-Item -ItemType Directory -Path $stagePath -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $temporaryRoot 'bin') -Destination $stagePath -Recurse
    Copy-Item -LiteralPath (Join-Path $temporaryRoot 'policy') -Destination $stagePath -Recurse
    Copy-Item -LiteralPath (Join-Path $temporaryRoot 'ferrispector.ps1') -Destination $stagePath
    Copy-Item -LiteralPath (Join-Path $temporaryRoot 'rabbitdlp-device-control.ps1') -Destination $stagePath
    Copy-Item -LiteralPath (Join-Path $temporaryRoot 'rabbitdlp-quarantine.ps1') -Destination $stagePath
    $clipboardGuard = Join-Path $temporaryRoot 'rabbitdlp-clipboard-guard.ps1'
    if (Test-Path -LiteralPath $clipboardGuard -PathType Leaf) { Copy-Item -LiteralPath $clipboardGuard -Destination $stagePath }
    Copy-Item -LiteralPath (Join-Path $temporaryRoot 'rabbitdlp-protect.ps1') -Destination $stagePath
    Copy-Item -LiteralPath (Join-Path $temporaryRoot 'restore-quarantined-file.ps1') -Destination $stagePath
    $packagedRemover = Join-Path $temporaryRoot 'remove-windows-endpoint.ps1'
    if (Test-Path -LiteralPath $packagedRemover -PathType Leaf) { Copy-Item -LiteralPath $packagedRemover -Destination $stagePath }
    Copy-Item -LiteralPath $notices -Destination $stagePath
    Copy-Item -LiteralPath $manifestPath -Destination $stagePath
    Move-Item -LiteralPath $stagePath -Destination $releasePath
    $script:RabbitDlpReleaseWasCreated = $true
  }

  $dataRoot = Join-Path $env:ProgramData 'B89\Ferrispector'
  $script:RabbitDlpDataWasCreated = -not (Test-Path -LiteralPath $dataRoot)
  New-Item -ItemType Directory -Path $dataRoot -Force | Out-Null
  Set-PrivateAcl -Path $dataRoot
  $eventsPath = Join-Path $dataRoot 'events.jsonl'
  if (-not (Test-Path -LiteralPath $eventsPath)) { [IO.File]::WriteAllText($eventsPath, '', [Text.UTF8Encoding]::new($false)) }
  $configPath = Join-Path $dataRoot 'config.json'
  $config = [ordered]@{
    schema_version = 2
    rules_path = (Join-Path $releasePath 'policy\dlp-rules.yarc')
    fingerprints_path = (Join-Path $releasePath 'policy\fingerprints.sha256')
    events_path = $eventsPath
    watch_roots = @($WatchRoot | Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath($_) })
    include_subdirectories = $true
    reconcile_interval_minutes = 60
    scope_mode = $ScopeMode
    exclude_paths = @($ExcludePath | Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath($_) })
  }
  if ($ScopeMode -eq 'fixed-volumes') {
    # Detection-first defaults for whole volumes (docs/33): bounded size and work per cycle and a
    # short pause between files. The policy decides any enforcement; quarantine starts off.
    $config.max_file_bytes = 64MB
    $config.max_files_per_cycle = 50000
    $config.file_pause_ms = 5
  }
  foreach ($limitName in @($script:RabbitDlpPreviousLimits.Keys)) { $config[$limitName] = $script:RabbitDlpPreviousLimits[$limitName] }
  # An update runs without these parameters: losing them would silently turn encryption off.
  $previousProtection = $null
  if (Test-Path -LiteralPath $configPath -PathType Leaf) {
    try { $previousProtection = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -ErrorAction Stop } catch { }
  }
  $config.protect_mode = if ($ProtectMode) { $ProtectMode } elseif ($previousProtection.protect_mode) { [string]$previousProtection.protect_mode } else { 'off' }
  $config.protect_recipient = if ($ProtectRecipient) { $ProtectRecipient } else { [string]$previousProtection.protect_recipient }
  $config.egress_roots = @(if ($PSBoundParameters.ContainsKey('EgressRoot')) { $EgressRoot } else { $previousProtection.egress_roots }) |
    Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath([string]$_) }
  $config.egress_roots = @($config.egress_roots | Where-Object { $_ })
  $previousProtection = $null
  if ($config.protect_mode -ne 'off') {
    if (-not $packageCanProtect) { throw 'Este paquete no incluye el módulo de cifrado; usa un paquete que lo incluya o -ProtectMode off.' }
    & (Join-Path $releasePath 'bin\rabbitdlp-protect.exe') check --recipient $config.protect_recipient | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Para cifrar hace falta -ProtectRecipient con la clave pública (age1...) de la empresa.' }
  }
  if ($DlpControlPlaneUrl) {
    Write-RabbitDlpProgress -Step 4 -Percent 52 -Message 'Inscribiendo el equipo en DLP de B89.'
    $controlPlane = [Uri]$DlpControlPlaneUrl
    if ($controlPlane.Scheme -ne 'https' -or $controlPlane.UserInfo -or $controlPlane.Query -or $controlPlane.Fragment) {
      throw 'DlpControlPlaneUrl must be an HTTPS origin or base path without credentials, query or fragment.'
    }
    # Upgrade/repair: with no new key, keep the endpoint's existing enrollment for the same console
    # instead of creating a duplicate endpoint that leaves the old one «Sin conexión» forever.
    $existingEnrollment = $null
    if (-not $DlpEnrollmentToken -and (Test-Path -LiteralPath $configPath -PathType Leaf)) {
      try {
        $candidate = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -ErrorAction Stop
        if ($candidate.schema_version -eq 2 -and
            [string]$candidate.agent_credential -match '^[A-Za-z0-9_-]{40,64}$' -and
            [string]$candidate.agent_id -match '^[A-Za-z0-9_.-]{1,16}$' -and
            ([string]$candidate.control_plane_url).Trim().TrimEnd('/').ToLowerInvariant() -eq $controlPlane.AbsoluteUri.TrimEnd('/').ToLowerInvariant()) {
          $existingEnrollment = $candidate
        }
      }
      catch { $existingEnrollment = $null }
    }
    if ($existingEnrollment) {
      $config.control_plane_url = $controlPlane.AbsoluteUri.TrimEnd('/')
      $config.agent_credential = [string]$existingEnrollment.agent_credential
      $config.agent_id = [string]$existingEnrollment.agent_id
      $existingEnrollment = $null
      Write-RabbitDlpProgress -Step 4 -Percent 68 -Message 'Se conservó la inscripción existente de este equipo.'
    }
    elseif ($DlpEnrollmentToken) {
      $secureToken = ConvertTo-SecureString -String $DlpEnrollmentToken -AsPlainText -Force
      $DlpEnrollmentToken = $null
    }
    elseif ($script:RabbitDlpSetupMode) {
      throw 'Este equipo no tiene una inscripción reutilizable para esa consola. Crea una clave en DLP de endpoints y pégala en el asistente.'
    }
    else {
      $secureToken = Read-Host 'Token de inscripción de DLP (se usa una vez para inscribir este equipo)' -AsSecureString
    }
    if ($secureToken) {
    $tokenBstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
    try {
      $enrollmentToken = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenBstr)
      if (-not $enrollmentToken) { throw 'A DLP enrollment token is required when a control plane is configured.' }
      $agentId = [guid]::NewGuid().ToString('N').Substring(0, 16)
      $enrollmentUri = $controlPlane.AbsoluteUri.TrimEnd('/') + '/api/dlp/agent/enroll'
      $enrollmentBody = @{ hostname = $env:COMPUTERNAME; agentId = $agentId; device = (Get-RabbitDlpDeviceFacts -Architecture $architecture) }
      try {
        $enrollment = Invoke-RestMethod -Method Post -Uri $enrollmentUri -Headers @{ Authorization = "Bearer $enrollmentToken" } `
          -UserAgent 'RabbitDLP-Setup/1.4 (Windows)' -ContentType 'application/json; charset=utf-8' `
          -Body ([Text.Encoding]::UTF8.GetBytes(($enrollmentBody | ConvertTo-Json -Compress -Depth 4))) -TimeoutSec 20
      }
      catch { throw (Get-RabbitDlpConsoleFailure -Failure $_ -ConsoleUrl $controlPlane.AbsoluteUri.TrimEnd('/')) }
      if (-not $enrollment.endpointId -or $enrollment.endpointCredential -notmatch '^[A-Za-z0-9_-]{40,64}$') { throw 'The DLP control plane did not return a new endpoint credential. Revoke the endpoint and create a fresh enrollment token.' }
      $script:RabbitDlpEnrollmentCompleted = $true
      # Si un paso posterior falla, la reversión retira este equipo de la consola con su credencial.
      $script:RabbitDlpNewCredential = [string]$enrollment.endpointCredential
      $script:RabbitDlpSecrets += $script:RabbitDlpNewCredential
      $script:RabbitDlpEnrolledUrl = $controlPlane.AbsoluteUri.TrimEnd('/')
      $config.control_plane_url = $controlPlane.AbsoluteUri.TrimEnd('/')
      $config.agent_credential = [string]$enrollment.endpointCredential
      $config.agent_id = $agentId
      Write-RabbitDlpProgress -Step 4 -Percent 68 -Message 'Inscripción completada; guardando la credencial protegida.'
    }
    finally {
      $enrollmentToken = $null
      [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenBstr)
      $secureToken.Dispose()
    }
    }
  }
  $script:RabbitDlpConfigPath = $configPath
  if (Test-Path -LiteralPath $configPath -PathType Leaf) {
    $script:RabbitDlpConfigBackupPath = $configPath + '.rabbitdlp-' + [guid]::NewGuid().ToString('N') + '.bak'
    Copy-Item -LiteralPath $configPath -Destination $script:RabbitDlpConfigBackupPath
    Set-PrivateAcl -Path $script:RabbitDlpConfigBackupPath
  }
  $legacyTask = Get-ScheduledTask -TaskName 'B89 Ferrispector' -ErrorAction SilentlyContinue
  $script:RabbitDlpLegacyTaskPresent = [bool]$legacyTask
  if ($legacyTask -and $legacyTask.State -eq 'Running') {
    $script:RabbitDlpLegacyTaskWasRunning = $true
    Stop-ScheduledTask -TaskName 'B89 Ferrispector'
    $legacyDeadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
      Start-Sleep -Milliseconds 250
      $legacyState = (Get-ScheduledTask -TaskName 'B89 Ferrispector' -ErrorAction Stop).State
    } while ($legacyState -eq 'Running' -and [DateTime]::UtcNow -lt $legacyDeadline)
    if ($legacyState -eq 'Running') { throw 'The previous Ferrispector task did not stop; RabbitDLP left it unchanged.' }
  }
  $existingRabbitTask = Get-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction SilentlyContinue
  if ($existingRabbitTask) {
    $script:RabbitDlpExistingTaskPresent = $true
    $script:RabbitDlpExistingTaskWasRunning = $existingRabbitTask.State -eq 'Running'
    $script:RabbitDlpExistingTaskWasDisabled = $existingRabbitTask.State -eq 'Disabled'
    $script:RabbitDlpExistingTaskXml = Export-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction Stop
    if ($script:RabbitDlpExistingTaskWasRunning) {
      Stop-ScheduledTask -TaskName 'RabbitDLP'
      $existingDeadline = [DateTime]::UtcNow.AddSeconds(15)
      do {
        Start-Sleep -Milliseconds 250
        $existingState = (Get-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction Stop).State
      } while ($existingState -eq 'Running' -and [DateTime]::UtcNow -lt $existingDeadline)
      if ($existingState -eq 'Running') { throw 'The existing RabbitDLP task did not stop; no installation changes were applied.' }
    }
  }
  $config | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $configPath -Encoding utf8
  $script:RabbitDlpConfigWasWritten = $true
  Set-PrivateAcl -Path $configPath
  if ($config.agent_credential) { $config.agent_credential = $null }
  $enrollment = $null

  # Always the native PowerShell; (Get-Process -Id $PID).Path registered the 32-bit host before.
  $powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $runnerPath = Join-Path $releasePath 'ferrispector.ps1'
  $taskArguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$runnerPath`" -Mode Watch -ConfigPath `"$configPath`""
  $action = New-ScheduledTaskAction -Execute $powerShell -Argument $taskArguments
  # Startup plus a 5-minute watchdog: if the agent stops for any reason (crash, restarts used up,
  # someone ending it), Task Scheduler starts it again; IgnoreNew keeps a single instance.
  $triggers = @(
    (New-ScheduledTaskTrigger -AtStartup),
    (New-ScheduledTaskTrigger -Once -At ([DateTime]::Now.AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 5))
  )
  $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  # The defaults refuse to start on battery and stop the task when a laptop is unplugged. With the
  # old startup-only trigger the endpoint then stayed «Sin conexión» until the next reboot.
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
  Write-RabbitDlpProgress -Step 5 -Percent 78 -Message 'Registrando el servicio RabbitDLP para iniciar con Windows.'
  Register-ScheduledTask -TaskName 'RabbitDLP' -Action $action -Trigger $triggers -Principal $principal -Settings $settings -Description 'Monitorea las carpetas aprobadas; gestiona cuarentena de huellas exactas y control USB opcional.' -Force -ErrorAction Stop | Out-Null
  $script:RabbitDlpNewTaskCreated = $true
  Write-RabbitDlpProgress -Step 5 -Percent 88 -Message 'Vinculando los eventos JSON con el agente Wazuh.'
  $agentConfigPath = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
  $script:RabbitDlpWazuhConfigBackupPath = Join-Path $dataRoot ('ossec.conf.' + [guid]::NewGuid().ToString('N') + '.bak')
  Copy-Item -LiteralPath $agentConfigPath -Destination $script:RabbitDlpWazuhConfigBackupPath
  $wazuhService = Get-Service -Name 'WazuhSvc' -ErrorAction Stop
  $script:RabbitDlpWazuhWasRunning = $wazuhService.Status -eq 'Running'
  $wazuhConfigChanged = Add-WazuhFerrispectorLocalfile
  $script:RabbitDlpWazuhConfigWasChanged = $wazuhConfigChanged
  if ($wazuhConfigChanged -and $wazuhService.Status -eq 'Running') { Restart-Service -Name 'WazuhSvc' -Force }
  elseif ($wazuhService.Status -ne 'Running') { Start-Service -Name 'WazuhSvc' }
  Write-RabbitDlpProgress -Step 6 -Percent 92 -Message 'Comprobando que el agente RabbitDLP puede arrancar.'
  # The task runs as SYSTEM without a console: if the agent stops at start-up, Task Scheduler only
  # reports an exit code. Run the same start-up validation here first so the error says why.
  $checkOutput = @(& $powerShell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $runnerPath -Mode Check -ConfigPath $configPath 2>&1 | ForEach-Object { [string]$_ })
  if ($LASTEXITCODE -ne 0 -or -not ($checkOutput -match '^RABBITDLP_CHECK_OK')) {
    $reason = (@($checkOutput | Where-Object { $_ -and $_ -notmatch '^\s*(\+|At |En |CategoryInfo|FullyQualifiedErrorId)' }) | Select-Object -First 3) -join ' '
    if (-not $reason) { $reason = "exit code $LASTEXITCODE" }
    throw "El agente RabbitDLP no supera la comprobación de arranque: $reason"
  }
  Write-RabbitDlpProgress -Step 6 -Percent 94 -Message 'Iniciando RabbitDLP y comprobando la tarea programada.'
  $taskStartedAt = Get-Date
  Start-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction Stop
  # A slow disk or antivirus scan of a fresh PowerShell host can take longer than 15 seconds.
  $deadline = [DateTime]::UtcNow.AddSeconds(60)
  do {
    Start-Sleep -Milliseconds 500
    $taskState = (Get-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction Stop).State
  } while ($taskState -ne 'Running' -and [DateTime]::UtcNow -lt $deadline)
  if ($taskState -ne 'Running') {
    $taskInfo = Get-ScheduledTaskInfo -TaskName 'RabbitDLP' -ErrorAction Stop
    $ranNow = $taskInfo.LastRunTime -and $taskInfo.LastRunTime -ge $taskStartedAt.AddSeconds(-2)
    $detail = if (-not $ranNow) {
      'Windows no llegó a iniciar la tarea programada (estado ' + $taskState + '). Comprueba que el Programador de tareas esté activo y que ninguna directiva bloquee tareas de SYSTEM.'
    } else {
      'La tarea se inició pero el agente terminó enseguida (resultado 0x{0:X}). Revisa la sección «Eventos» del diagnóstico de RabbitDLP.' -f [uint32]$taskInfo.LastTaskResult
    }
    throw "RabbitDLP failed to start. $detail"
  }
  if ($script:RabbitDlpLegacyTaskPresent) { Unregister-ScheduledTask -TaskName 'B89 Ferrispector' -Confirm:$false }
  $restoreToolsRoot = Join-Path $env:ProgramData 'B89\RabbitDLP'
  New-Item -ItemType Directory -Path $restoreToolsRoot -Force | Out-Null
  Set-PrivateAcl -Path $restoreToolsRoot
  $localUtilities = @('rabbitdlp-device-control.ps1', 'rabbitdlp-quarantine.ps1', 'restore-quarantined-file.ps1')
  # ZIP channel: keep a local removal path next to the restore tools (the EXE also has its uninstaller).
  if (Test-Path -LiteralPath (Join-Path $releasePath 'remove-windows-endpoint.ps1') -PathType Leaf) { $localUtilities += 'remove-windows-endpoint.ps1' }
  foreach ($utilityName in $localUtilities) {
    $utilityDestination = Join-Path $restoreToolsRoot $utilityName
    if (Test-Path -LiteralPath $utilityDestination -PathType Leaf) {
      $utilityBackup = Join-Path $temporaryRoot ($utilityName + '.backup')
      Copy-Item -LiteralPath $utilityDestination -Destination $utilityBackup -Force
      $script:RabbitDlpRestoreToolsBackups[$utilityDestination] = $utilityBackup
    } else { $script:RabbitDlpRestoreToolsCreated[$utilityDestination] = $true }
    Copy-Item -LiteralPath (Join-Path $releasePath $utilityName) -Destination $utilityDestination -Force
    Set-PrivateAcl -Path $utilityDestination
  }
  $script:RabbitDlpCommitted = $true
  $script:RabbitDlpNewCredential = $null
  if ($script:RabbitDlpConfigBackupPath -and (Test-Path -LiteralPath $script:RabbitDlpConfigBackupPath)) {
    Remove-Item -LiteralPath $script:RabbitDlpConfigBackupPath -Force -ErrorAction SilentlyContinue
  }
  if ($script:RabbitDlpWazuhConfigBackupPath -and (Test-Path -LiteralPath $script:RabbitDlpWazuhConfigBackupPath)) {
    Remove-Item -LiteralPath $script:RabbitDlpWazuhConfigBackupPath -Force -ErrorAction SilentlyContinue
  }
  # Old layouts: the pre-RabbitDLP folder and the engine releases that the 32-bit installer host
  # left under "Program Files (x86)". The running task now points at $installRoot only.
  $oldInstallRoots = @(Join-Path $programFiles 'B89\Ferrispector')
  if (${env:ProgramFiles(x86)}) {
    $oldInstallRoots += Join-Path ${env:ProgramFiles(x86)} 'B89\Ferrispector'
    $wowRoot = Join-Path ${env:ProgramFiles(x86)} 'B89\RabbitDLP'
    if ($wowRoot -ne $installRoot) { $oldInstallRoots += $wowRoot }
  }
  foreach ($oldInstallRoot in $oldInstallRoots) {
    if (Test-Path -LiteralPath $oldInstallRoot) { Remove-Item -LiteralPath $oldInstallRoot -Recurse -Force -ErrorAction SilentlyContinue }
  }
  $finishedMessage = if ($script:RabbitDlpRestartRequired) {
    'RabbitDLP está instalado; reinicia Windows para completar los cambios solicitados por MSI de Wazuh.'
  } else { 'RabbitDLP está instalado y conectado a B89.' }
  Write-RabbitDlpProgress -Step 7 -Percent 100 -Message $finishedMessage
}
catch {
  $failureRecord = $_
  $rollbackFailures = [Collections.Generic.List[string]]::new()
  $preserveDataRoot = $false
  if (-not $script:RabbitDlpCommitted) {
    if ($script:RabbitDlpExistingTaskPresent -and $script:RabbitDlpExistingTaskXml) {
      Invoke-RabbitDlpRollbackStep 'detener tarea RabbitDLP' {
        $currentTask = Get-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction Stop
        if ($currentTask.State -eq 'Running') { Stop-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction Stop }
      } $rollbackFailures | Out-Null
      Invoke-RabbitDlpRollbackStep 'restaurar definición de tarea RabbitDLP' {
        Register-ScheduledTask -TaskName 'RabbitDLP' -Xml $script:RabbitDlpExistingTaskXml -Force -ErrorAction Stop | Out-Null
      } $rollbackFailures | Out-Null
      if ($script:RabbitDlpExistingTaskWasDisabled) {
        Invoke-RabbitDlpRollbackStep 'restaurar estado deshabilitado de RabbitDLP' { Disable-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction Stop | Out-Null } $rollbackFailures | Out-Null
      }
      elseif ($script:RabbitDlpExistingTaskWasRunning) {
        Invoke-RabbitDlpRollbackStep 'reiniciar tarea RabbitDLP anterior' { Start-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction Stop } $rollbackFailures | Out-Null
      }
    }
    elseif ($script:RabbitDlpNewTaskCreated) {
      Invoke-RabbitDlpRollbackStep 'detener tarea RabbitDLP nueva' {
        $currentTask = Get-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction SilentlyContinue
        if ($currentTask -and $currentTask.State -eq 'Running') { Stop-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction Stop }
      } $rollbackFailures | Out-Null
      Invoke-RabbitDlpRollbackStep 'quitar tarea RabbitDLP nueva' { Unregister-ScheduledTask -TaskName 'RabbitDLP' -Confirm:$false -ErrorAction Stop } $rollbackFailures | Out-Null
    }

    $configRestored = $true
    if ($script:RabbitDlpConfigWasWritten -and $script:RabbitDlpConfigPath) {
      if ($script:RabbitDlpConfigBackupPath -and (Test-Path -LiteralPath $script:RabbitDlpConfigBackupPath -PathType Leaf)) {
        $configRestored = Invoke-RabbitDlpRollbackStep 'restaurar config.json' {
          Copy-Item -LiteralPath $script:RabbitDlpConfigBackupPath -Destination $script:RabbitDlpConfigPath -Force -ErrorAction Stop
          Set-PrivateAcl -Path $script:RabbitDlpConfigPath
        } $rollbackFailures
      }
      else {
        $configRestored = Invoke-RabbitDlpRollbackStep 'quitar config.json nuevo' {
          Remove-Item -LiteralPath $script:RabbitDlpConfigPath -Force -ErrorAction Stop
        } $rollbackFailures
      }
    }
    $wazuhConfigRestored = $true
    if ($script:RabbitDlpWazuhConfigBackupPath -and (Test-Path -LiteralPath $script:RabbitDlpWazuhConfigBackupPath -PathType Leaf)) {
      $wazuhConfigRestored = Invoke-RabbitDlpRollbackStep 'restaurar ossec.conf de Wazuh' {
        Copy-Item -LiteralPath $script:RabbitDlpWazuhConfigBackupPath -Destination 'C:\Program Files (x86)\ossec-agent\ossec.conf' -Force -ErrorAction Stop
      } $rollbackFailures
      if ($wazuhConfigRestored -and $script:RabbitDlpWazuhConfigWasChanged) {
        if ($script:RabbitDlpWazuhWasRunning) {
          Invoke-RabbitDlpRollbackStep 'reiniciar Wazuh con su config restaurada' { Restart-Service -Name 'WazuhSvc' -Force -ErrorAction Stop } $rollbackFailures | Out-Null
        }
        else {
          Invoke-RabbitDlpRollbackStep 'detener Wazuh para conservar estado anterior' { Stop-Service -Name 'WazuhSvc' -Force -ErrorAction Stop } $rollbackFailures | Out-Null
        }
      }
      if (-not $wazuhConfigRestored) { $preserveDataRoot = $true }
    }

    foreach ($utilityDestination in $script:RabbitDlpRestoreToolsBackups.Keys) {
      $utilityBackup = $script:RabbitDlpRestoreToolsBackups[$utilityDestination]
      if (Test-Path -LiteralPath $utilityBackup -PathType Leaf) {
        Invoke-RabbitDlpRollbackStep "restaurar utilidad $utilityDestination" {
          Copy-Item -LiteralPath $utilityBackup -Destination $utilityDestination -Force -ErrorAction Stop
          Set-PrivateAcl -Path $utilityDestination
        } $rollbackFailures | Out-Null
      }
    }
    foreach ($utilityDestination in $script:RabbitDlpRestoreToolsCreated.Keys) {
      Invoke-RabbitDlpRollbackStep "quitar utilidad nueva $utilityDestination" {
        Remove-Item -LiteralPath $utilityDestination -Force -ErrorAction Stop
      } $rollbackFailures | Out-Null
    }
    if ($script:RabbitDlpLegacyTaskPresent -and $script:RabbitDlpLegacyTaskWasRunning) {
      Invoke-RabbitDlpRollbackStep 'reiniciar tarea Ferrispector anterior' { Start-ScheduledTask -TaskName 'B89 Ferrispector' -ErrorAction Stop } $rollbackFailures | Out-Null
    }
    if ($script:RabbitDlpStagePath -and (Test-Path -LiteralPath $script:RabbitDlpStagePath)) {
      Invoke-RabbitDlpRollbackStep 'quitar release staging' {
        Remove-Item -LiteralPath $script:RabbitDlpStagePath -Recurse -Force -ErrorAction Stop
      } $rollbackFailures | Out-Null
    }
    if ($script:RabbitDlpReleaseWasCreated -and $script:RabbitDlpReleasePath -and (Test-Path -LiteralPath $script:RabbitDlpReleasePath)) {
      Invoke-RabbitDlpRollbackStep 'quitar release RabbitDLP nuevo' {
        Remove-Item -LiteralPath $script:RabbitDlpReleasePath -Recurse -Force -ErrorAction Stop
      } $rollbackFailures | Out-Null
    }

    if ($script:RabbitDlpNewCredential -and $script:RabbitDlpEnrolledUrl) {
      $withdrawn = Invoke-RabbitDlpRollbackStep 'retirar inscripción B89' {
        Invoke-RestMethod -Method Post -Uri ($script:RabbitDlpEnrolledUrl + '/api/dlp/agent/withdraw') `
          -Headers @{ Authorization = 'Bearer ' + $script:RabbitDlpNewCredential } -UserAgent 'RabbitDLP-Setup/1.4 (Windows)' `
          -ContentType 'application/json' -Body '{}' -TimeoutSec 15 -ErrorAction Stop | Out-Null
      } $rollbackFailures
      if ($withdrawn) { $script:RabbitDlpEnrollmentCompleted = $false; $script:RabbitDlpNewCredential = $null }
      else { $script:RabbitDlpPreserveTemporaryRoot = $true }
    }
    if ($script:RabbitDlpWazuhInstalledNow) {
      Invoke-RabbitDlpRollbackStep 'desinstalar Wazuh instalado por este intento' {
        $wazuhProduct = Get-ChildItem 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction Stop |
          Where-Object { ([string](Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop).DisplayName) -like 'Wazuh Agent*' } |
          Select-Object -First 1
        if ($wazuhProduct -and $wazuhProduct.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$') {
          $uninstall = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/x', $wazuhProduct.PSChildName, '/qn', '/norestart') -Wait -PassThru -ErrorAction Stop
          if ($uninstall.ExitCode -notin @(0, 1605, 1614, 3010)) { throw "msiexec rollback returned $($uninstall.ExitCode)." }
        }
        else { throw 'No se encontró el producto MSI de Wazuh que instaló este intento.' }
      } $rollbackFailures | Out-Null
    }

    if ($rollbackFailures.Count -eq 0 -and $configRestored -and $script:RabbitDlpConfigBackupPath -and (Test-Path -LiteralPath $script:RabbitDlpConfigBackupPath)) {
      Invoke-RabbitDlpRollbackStep 'quitar respaldo config.json ya restaurado' {
        Remove-Item -LiteralPath $script:RabbitDlpConfigBackupPath -Force -ErrorAction Stop
      } $rollbackFailures | Out-Null
    }
    if ($rollbackFailures.Count -eq 0 -and $wazuhConfigRestored -and $script:RabbitDlpWazuhConfigBackupPath -and (Test-Path -LiteralPath $script:RabbitDlpWazuhConfigBackupPath)) {
      Invoke-RabbitDlpRollbackStep 'quitar respaldo ossec.conf ya restaurado' {
        Remove-Item -LiteralPath $script:RabbitDlpWazuhConfigBackupPath -Force -ErrorAction Stop
      } $rollbackFailures | Out-Null
    }
    if ($rollbackFailures.Count -eq 0 -and $script:RabbitDlpDataWasCreated -and $dataRoot -and (Test-Path -LiteralPath $dataRoot) -and -not $preserveDataRoot) {
      Invoke-RabbitDlpRollbackStep 'quitar datos nuevos de RabbitDLP' {
        Remove-Item -LiteralPath $dataRoot -Recurse -Force -ErrorAction Stop
      } $rollbackFailures | Out-Null
    }
    elseif ($preserveDataRoot) { $script:RabbitDlpPreserveDataRoot = $true }
  }

  $rollbackError = $null
  if ($rollbackFailures.Count -gt 0) {
    $script:RabbitDlpPreserveTemporaryRoot = $true
    if ($dataRoot -and (Test-Path -LiteralPath $dataRoot)) { $script:RabbitDlpPreserveDataRoot = $true }
    $rollbackError = ($rollbackFailures -join [Environment]::NewLine)
    if ($temporaryRoot) { $rollbackError += [Environment]::NewLine + 'Respaldo de recuperación conservado: ' + $temporaryRoot }
    if ($script:RabbitDlpPreserveDataRoot -and $dataRoot) { $rollbackError += [Environment]::NewLine + 'Respaldo Wazuh/config conservado: ' + $dataRoot }
  }
  Write-RabbitDlpFailure -Failure $failureRecord -RollbackError $rollbackError
  $exitCode = if ($rollbackFailures.Count -gt 0) { 70 } else { $script:RabbitDlpFailureExitCode }
  [Environment]::ExitCode = $exitCode
  exit $exitCode
}
finally {
  if (-not $script:RabbitDlpPreserveTemporaryRoot -and $temporaryRoot -and (Test-Path -LiteralPath $temporaryRoot)) {
    Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
  }
  if ($script:RabbitDlpCommitted -and $script:RabbitDlpMsiLogPath -and (Test-Path -LiteralPath $script:RabbitDlpMsiLogPath)) {
    Remove-Item -LiteralPath $script:RabbitDlpMsiLogPath -Force -ErrorAction SilentlyContinue
  }
}
