[CmdletBinding()]
param(
  # Archivo con el código de desinstalación que la consola mostró al revocar el equipo. Se lee y se
  # borra; el código nunca va en la línea de comandos.
  [string] $UninstallCodeFile,
  # Solo valida el código con la consola y deja una autorización local de 15 minutos (desinstalador
  # EXE: pregunta el código antes de empezar y quita después).
  [switch] $VerifyOnly,
  # Conserva el agente Wazuh (por omisión se desinstala junto con RabbitDLP).
  [switch] $KeepWazuh
)

$ErrorActionPreference = 'Stop'

# Retira RabbitDLP instalado con el asistente EXE (lo ejecuta su desinstalador) o con el ZIP
# (copia local en %ProgramData%\B89\RabbitDLP\remove-windows-endpoint.ps1). Quita las tareas, el
# agente Wazuh que RabbitDLP conectó con B89 (salvo -KeepWazuh) y preserva la cuarentena.
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Ejecuta la retirada de RabbitDLP desde PowerShell como administrador; no se modificó el equipo.'
}

$dataRoot = Join-Path $env:ProgramData 'B89\Ferrispector'

# Código de desinstalación (docs/33). Un equipo conectado a B89 solo se desinstala con el código de
# un solo uso que la consola emite al revocarlo; sin él no se modifica nada. Códigos de salida:
# 2 código incorrecto, 3 código bloqueado/vencido/usado, 4 equipo no revocado, 5 sin conexión.
$authorizationPath = Join-Path $dataRoot 'uninstall-authorized.json'
function Exit-RabbitDlpUninstall([int] $Code, [string] $Message) {
  [Console]::Error.WriteLine($Message)
  exit $Code
}
function Test-RabbitDlpUninstallAuthorization {
  $configPath = Join-Path $dataRoot 'config.json'
  if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) { return }  # sin inscripción: nada que proteger
  $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
  $url = [string]$config.control_plane_url
  $credential = [string]$config.agent_credential
  if (-not $url -or -not $credential) { return }  # instalación local sin consola
  if (Test-Path -LiteralPath $authorizationPath -PathType Leaf) {
    try {
      $granted = Get-Content -LiteralPath $authorizationPath -Raw | ConvertFrom-Json
      $at = [DateTimeOffset]::Parse([string]$granted.authorizedAt)
      if (([DateTimeOffset]::UtcNow - $at).TotalMinutes -le 15 -and -not $VerifyOnly) { return }
    }
    catch { }
  }
  $code = ''
  if ($UninstallCodeFile -and (Test-Path -LiteralPath $UninstallCodeFile -PathType Leaf)) {
    $code = (Get-Content -LiteralPath $UninstallCodeFile -Raw).Trim()
    Remove-Item -LiteralPath $UninstallCodeFile -Force -ErrorAction SilentlyContinue
  }
  if (-not $code) {
    Exit-RabbitDlpUninstall 2 'Falta el código de desinstalación. Pídelo a tu equipo de seguridad: la consola B89 lo muestra al revocar este equipo.'
  }
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $body = @{ code = $code } | ConvertTo-Json -Compress
  $code = ''
  try {
    $answer = Invoke-RestMethod -Method Post -Uri ($url.TrimEnd('/') + '/api/dlp/agent/uninstall') -TimeoutSec 20 `
      -Headers @{ Authorization = "Bearer $credential" } -ContentType 'application/json' -Body $body -UserAgent 'RabbitDLP-Uninstall/1.4 (Windows)'
  }
  catch {
    $status = 0
    try { $status = [int]$_.Exception.Response.StatusCode } catch { }
    if ($status -eq 404) {
      Exit-RabbitDlpUninstall 4 'Este equipo todavía no fue revocado en la consola B89. Pide a tu equipo de seguridad que lo revoque: así obtienen el código de desinstalación.'
    }
    Exit-RabbitDlpUninstall 5 'No se pudo validar el código con la consola B89. Revisa la conexión a Internet e inténtalo de nuevo; no se modificó el equipo.'
  }
  if ($answer.authorized -ne $true) {
    if ([string]$answer.reason -eq 'locked') {
      Exit-RabbitDlpUninstall 3 'El código ya se usó, venció o se bloqueó por demasiados intentos. Pide uno nuevo en la consola B89 (DLP de endpoints → equipo revocado → Nuevo código).'
    }
    Exit-RabbitDlpUninstall 2 'El código de desinstalación no es correcto. Revisa que lo escribiste tal como lo muestra la consola.'
  }
  @{ authorizedAt = [DateTimeOffset]::UtcNow.ToString('o') } | ConvertTo-Json | Set-Content -LiteralPath $authorizationPath -Encoding UTF8
}
Test-RabbitDlpUninstallAuthorization
if ($VerifyOnly) {
  Write-Output 'Código de desinstalación aceptado.'
  exit 0
}
Remove-Item -LiteralPath $authorizationPath -Force -ErrorAction SilentlyContinue

$restoreToolsRoot = Join-Path $env:ProgramData 'B89\RabbitDLP'
$usbStatePath = Join-Path $dataRoot 'usb-device-control-state.json'
$preserveUsbState = $false
$hasQuarantine = $false

function Remove-WazuhRabbitDlpLocalfile {
  $agentConfig = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
  if (-not (Test-Path -LiteralPath $agentConfig -PathType Leaf)) { return $false }

  $current = Get-Content -LiteralPath $agentConfig -Raw
  $begin = '<!-- B89:FERRISPECTOR:BEGIN -->'
  $end = '<!-- B89:FERRISPECTOR:END -->'
  $pattern = '(?s)\s*' + [regex]::Escape($begin) + '.*?' + [regex]::Escape($end)
  $updated = [regex]::Replace($current, $pattern, '', 1)
  if ($updated -ceq $current) { return $false }

  $backupPath = $agentConfig + '.rabbitdlp-backup'
  Copy-Item -LiteralPath $agentConfig -Destination $backupPath -Force
  [IO.File]::WriteAllText($agentConfig, $updated, [Text.UTF8Encoding]::new($false))
  return $true
}

foreach ($taskName in @('RabbitDLP Update', 'RabbitDLP', 'RabbitDLP Portapapeles', 'B89 Ferrispector')) {
  $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  if (-not $task) { continue }
  Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
}

$quarantineRecords = Join-Path $dataRoot 'quarantine\records'
$hasQuarantine = (Test-Path -LiteralPath $quarantineRecords -PathType Container) -and
  [bool](Get-ChildItem -LiteralPath $quarantineRecords -Filter '*.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1)

if ((Test-Path -LiteralPath $usbStatePath -PathType Leaf) -and
    (Test-Path -LiteralPath (Join-Path $restoreToolsRoot 'rabbitdlp-device-control.ps1') -PathType Leaf)) {
  try {
    . (Join-Path $restoreToolsRoot 'rabbitdlp-device-control.ps1')
    Remove-RabbitDlpUsbPolicy -DataRoot $dataRoot
  }
  catch {
    $preserveUsbState = $true
    Write-Warning ('RabbitDLP dejó intacta una política USB que otro administrador modificó: ' + $_.Exception.Message)
  }
}

$wazuhChanged = Remove-WazuhRabbitDlpLocalfile
if ($wazuhChanged) {
  $wazuh = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
  if ($wazuh -and $wazuh.Status -eq 'Running') { Restart-Service -Name 'WazuhSvc' -Force }
}

# Inno Setup removes only the files it installed; the engine releases are created by the install
# script. Older builds ran that script as 32-bit PowerShell, so releases may sit under either
# Program Files folder.
$nativeProgramFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$programRoots = @(
  (Join-Path $nativeProgramFiles 'B89\Ferrispector'),
  (Join-Path $nativeProgramFiles 'B89\RabbitDLP\releases')
)
if (${env:ProgramFiles(x86)}) {
  $programRoots += Join-Path ${env:ProgramFiles(x86)} 'B89\Ferrispector'
  $programRoots += Join-Path ${env:ProgramFiles(x86)} 'B89\RabbitDLP'
}
foreach ($path in $programRoots) {
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
}

# ZIP channel: nothing else removes the engine releases created by the install script. The EXE
# uninstaller deletes its own {app} files afterwards; an empty root is removed here.
$zipInstallRoot = Join-Path $(if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }) 'B89\RabbitDLP'
$zipReleases = Join-Path $zipInstallRoot 'releases'
if (Test-Path -LiteralPath $zipReleases) { Remove-Item -LiteralPath $zipReleases -Recurse -Force }
if ((Test-Path -LiteralPath $zipInstallRoot) -and -not (Get-ChildItem -LiteralPath $zipInstallRoot -Force | Select-Object -First 1)) {
  Remove-Item -LiteralPath $zipInstallRoot -Force
}

if (Test-Path -LiteralPath $dataRoot) {
  if (-not $hasQuarantine -and -not $preserveUsbState) {
    Remove-Item -LiteralPath $dataRoot -Recurse -Force
  }
  else {
    foreach ($child in (Get-ChildItem -LiteralPath $dataRoot -Force)) {
      $keep = ($hasQuarantine -and $child.Name -eq 'quarantine') -or
        ($preserveUsbState -and $child.Name -eq 'usb-device-control-state.json')
      if (-not $keep) { Remove-Item -LiteralPath $child.FullName -Recurse -Force }
    }
  }
}

$diagnosticRoot = Join-Path $env:ProgramData 'B89\RabbitDLP\Logs'
$guardRoot = Join-Path $env:ProgramData 'B89\RabbitDLP\Guard'
if (Test-Path -LiteralPath $guardRoot) { Remove-Item -LiteralPath $guardRoot -Recurse -Force -ErrorAction SilentlyContinue }
if (Test-Path -LiteralPath $diagnosticRoot) { Remove-Item -LiteralPath $diagnosticRoot -Recurse -Force }
$rabbitDlpProgramDataRoot = Join-Path $env:ProgramData 'B89\RabbitDLP'
if (-not $hasQuarantine -and -not $preserveUsbState -and (Test-Path -LiteralPath $rabbitDlpProgramDataRoot)) {
  Remove-Item -LiteralPath $rabbitDlpProgramDataRoot -Recurse -Force
}
if ((Test-Path -LiteralPath $rabbitDlpProgramDataRoot) -and
    -not (Get-ChildItem -LiteralPath $rabbitDlpProgramDataRoot -Force | Select-Object -First 1)) {
  Remove-Item -LiteralPath $rabbitDlpProgramDataRoot -Force
}

# Agente Wazuh: se desinstala con RabbitDLP (docs/33). El MSI oficial se quita por su código de
# producto; lo que deje en disco (registros, claves) se borra después.
$wazuhRemoved = $false
if (-not $KeepWazuh) {
  $uninstallKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
  $wazuhProducts = @(Get-ItemProperty -Path $uninstallKeys -ErrorAction SilentlyContinue |
    Where-Object { [string]$_.DisplayName -like 'Wazuh Agent*' -and $_.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$' })
  if ($wazuhProducts.Count -gt 0 -or (Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue)) {
    Stop-Service -Name 'WazuhSvc' -Force -ErrorAction SilentlyContinue
    foreach ($product in $wazuhProducts) {
      $process = Start-Process -FilePath 'msiexec.exe' -ArgumentList ('/x ' + $product.PSChildName + ' /qn /norestart') -Wait -PassThru
      if ($process.ExitCode -notin @(0, 1605, 3010)) { Write-Warning ('El desinstalador de Wazuh terminó con el código ' + $process.ExitCode + '.') }
    }
    $wazuhHome = 'C:\Program Files (x86)\ossec-agent'
    if (-not (Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue)) {
      if (Test-Path -LiteralPath $wazuhHome) { Remove-Item -LiteralPath $wazuhHome -Recurse -Force -ErrorAction SilentlyContinue }
      $wazuhRemoved = $true
    }
    else { Write-Warning 'El agente Wazuh sigue instalado; quítalo desde «Aplicaciones» de Windows.' }
  }
}

if ($wazuhRemoved) { Write-Output 'RabbitDLP y el agente Wazuh se quitaron de este equipo.' }
else { Write-Output 'RabbitDLP se quitó de este equipo.' }
if ($hasQuarantine) {
  $restoreTool = Join-Path $rabbitDlpProgramDataRoot 'restore-quarantined-file.ps1'
  Write-Output 'La cuarentena quedó preservada. Lista los elementos desde PowerShell como administrador con:'
  Write-Output ('powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + $restoreTool + '" -List')
}
if ($preserveUsbState) { Write-Output 'Se conservó el estado USB para revisar el conflicto con la política externa antes de limpiar Defender.' }
Write-Output 'Revoke the endpoint credential from DLP de endpoints if this computer must be disconnected remotely.'
