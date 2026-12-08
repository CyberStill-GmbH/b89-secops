<#
.SYNOPSIS
  Diagnóstico de RabbitDLP en un equipo Windows: por qué la consola lo muestra «Sin conexión».

.DESCRIPTION
  Solo lectura por defecto. Revisa la tarea programada, la energía (batería), la arquitectura de
  PowerShell, la configuración (sin mostrar la credencial), las carpetas vigiladas, el latido
  contra la consola y los últimos eventos del agente. Con -Repair vuelve a registrar la tarea
  RabbitDLP con la configuración corregida (PowerShell de 64 bits, arranque con batería,
  vigilancia cada 5 minutos) y la inicia; no toca la credencial ni la política.

  Ejecutar en Windows PowerShell como administrador:
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\diagnose-windows-endpoint.ps1
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\diagnose-windows-endpoint.ps1 -Repair

  El informe se guarda también en %PUBLIC%\Documents\RabbitDLP-diagnostico.txt para compartirlo
  con el SOC. Nunca incluye la credencial del equipo ni rutas de archivos analizados.
#>
[CmdletBinding()]
param(
  [switch] $Repair
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$report = [Collections.Generic.List[string]]::new()
$findings = [Collections.Generic.List[string]]::new()
function Add-Line([string] $Text) { $report.Add($Text); Write-Output $Text }
function Add-Finding([string] $Text) { $findings.Add($Text) }

$identity = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Ejecuta este diagnóstico desde Windows PowerShell como administrador: la configuración y la tarea de RabbitDLP solo son legibles para SYSTEM y Administradores.'
}

$programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$dataRoot = Join-Path $env:ProgramData 'B89\Ferrispector'
$configPath = Join-Path $dataRoot 'config.json'
$eventsPath = Join-Path $dataRoot 'events.jsonl'

Add-Line "RabbitDLP · diagnóstico de $env:COMPUTERNAME · $([DateTime]::Now.ToString('yyyy-MM-dd HH:mm:ss zzz'))"
Add-Line ('Windows {0} · PowerShell {1} de {2} bits' -f [Environment]::OSVersion.Version, $PSVersionTable.PSVersion, $(if ([Environment]::Is64BitProcess) { 64 } else { 32 }))

# ------------------------------------------------------------------ energía
$battery = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
if ($battery) {
  $onAc = [int]$battery.BatteryStatus -ne 1
  Add-Line ("Energía: portátil con batería ({0}% · {1})" -f $battery.EstimatedChargeRemaining, $(if ($onAc) { 'conectado a la corriente' } else { 'usando batería' }))
}
else { Add-Line 'Energía: sin batería (equipo de escritorio)' }

# ------------------------------------------------------------------ tarea programada
$task = Get-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction SilentlyContinue
$legacy = Get-ScheduledTask -TaskName 'B89 Ferrispector' -ErrorAction SilentlyContinue
if (-not $task -and $legacy) { $task = $legacy; Add-Finding 'La tarea es la heredada «B89 Ferrispector»: reinstala RabbitDLP con el instalador actual.' }
if (-not $task) {
  Add-Line 'Tarea: no existe'
  Add-Finding 'No existe la tarea RabbitDLP: el agente no se inicia con Windows. Reinstala RabbitDLP.'
}
else {
  $info = Get-ScheduledTaskInfo -TaskName $task.TaskName -ErrorAction SilentlyContinue
  $action = @($task.Actions)[0]
  Add-Line ("Tarea: {0} · estado {1} · última ejecución {2} · resultado 0x{3:X} · próxima {4}" -f $task.TaskName, $task.State, $info.LastRunTime, [uint32]$info.LastTaskResult, $info.NextRunTime)
  Add-Line ("  Programa: {0}" -f $action.Execute)
  Add-Line ("  Batería: no iniciar={0} · detener al desenchufar={1} · reintentos={2} · disparadores={3}" -f $task.Settings.DisallowStartIfOnBatteries, $task.Settings.StopIfGoingOnBatteries, $task.Settings.RestartCount, @($task.Triggers).Count)
  if ($task.State -eq 'Disabled') { Add-Finding 'La tarea está deshabilitada.' }
  if ($task.Settings.DisallowStartIfOnBatteries -or $task.Settings.StopIfGoingOnBatteries) {
    Add-Finding 'La tarea no corre con batería: Windows la detiene al desenchufar el portátil y solo vuelve al reiniciar. Usa -Repair.'
  }
  if ([string]$action.Execute -match '(?i)\\SysWOW64\\') {
    Add-Finding 'La tarea usa PowerShell de 32 bits (instalador antiguo). Usa -Repair o reinstala.'
  }
  if (@($task.Triggers | Where-Object { $_.Repetition -and $_.Repetition.Interval }).Count -eq 0) {
    Add-Finding 'La tarea solo arranca al iniciar Windows: si el agente se detiene, nadie lo vuelve a levantar. Usa -Repair.'
  }
}

$running = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
  Where-Object { [string]$_.CommandLine -match '(?i)ferrispector\.ps1' })
Add-Line ("Proceso del agente: {0}" -f $(if ($running.Count) { "en ejecución (PID $($running[0].ProcessId))" } else { 'no está en ejecución' }))
if (-not $running.Count) { Add-Finding 'El agente no está en ejecución en este momento.' }

# ------------------------------------------------------------------ configuración
$config = $null
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
  Add-Line 'Configuración: no existe'
  Add-Finding 'Falta la configuración del agente: reinstala RabbitDLP con una clave nueva.'
}
else {
  $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
  $hasCredential = [string]$config.agent_credential -match '^[A-Za-z0-9_-]{40,64}$'
  Add-Line ("Configuración: versión {0} · consola {1} · agente {2} · credencial {3}" -f $config.schema_version, $config.control_plane_url, $config.agent_id, $(if ($hasCredential) { 'presente' } else { 'AUSENTE' }))
  if (-not $hasCredential) { Add-Finding 'La configuración no tiene credencial: el equipo nunca podrá conectarse. Reinstala con una clave nueva.' }
  foreach ($root in @($config.watch_roots)) {
    $exists = Test-Path -LiteralPath ([string]$root) -PathType Container
    Add-Line ("  Carpeta vigilada: {0} · {1}" -f $root, $(if ($exists) { 'disponible' } else { 'NO EXISTE' }))
    if (-not $exists) { Add-Finding "La carpeta vigilada $root no existe. Los agentes anteriores a esta versión se detenían al iniciar por este motivo." }
    if ([string]$root -match '^[A-Za-z]:\\?$') {
      Add-Finding "La carpeta vigilada $root es un disco completo: cada revisión recorre todo el disco y tarda mucho. Reinstala eligiendo solo las carpetas aprobadas (por ejemplo, Documentos o una carpeta de OneDrive)."
    }
  }
  $rules = [string]$config.rules_path
  if ($rules -match '(?i)Program Files \(x86\)') { Add-Finding 'El motor quedó en «Program Files (x86)» por el instalador antiguo de 32 bits; reinstala para corregirlo.' }
  if ($rules -and -not (Test-Path -LiteralPath $rules -PathType Leaf)) { Add-Finding "Falta el archivo de reglas $rules." }
  $engine = Join-Path (Split-Path -Parent (Split-Path -Parent $rules)) 'bin\yr.exe'
  if ($rules -and -not (Test-Path -LiteralPath $engine -PathType Leaf)) { Add-Finding "Falta el motor YARA-X en $engine." }
  $runner = Join-Path (Split-Path -Parent (Split-Path -Parent $rules)) 'ferrispector.ps1'
  if (Test-Path -LiteralPath $runner -PathType Leaf) {
    $runnerText = Get-Content -LiteralPath $runner -Raw
    if ($runnerText -notmatch 'AllowEmptyCollection') {
      Add-Finding 'El agente instalado es anterior a la corrección de política vacía: no aplica la política ni analiza archivos. Reinstala con el instalador actual.'
    }
    if ($runnerText -notmatch '/api/dlp/agent/heartbeat') { Add-Finding 'El agente instalado no envía latidos: reinstala con el instalador actual.' }
    elseif ($runnerText -notmatch 'request\.UserAgent') {
      Add-Finding 'El latido del agente instalado no envía User-Agent y el balanceador de la consola lo rechaza (403, registrado como DLP_CREDENTIAL_REJECTED aunque la credencial es válida). Reinstala con el instalador actual; no hace falta una clave nueva.'
    }
  }
}

# ------------------------------------------------------------------ conectividad
if ($config -and $config.control_plane_url -and $config.agent_credential) {
  $uri = ([string]$config.control_plane_url).TrimEnd('/') + '/api/dlp/agent/heartbeat'
  try {
    # Mismo User-Agent que el latido del agente, para probar exactamente lo que ve el balanceador.
    $response = Invoke-WebRequest -Method Post -Uri $uri -Headers @{ Authorization = "Bearer $($config.agent_credential)" } -UserAgent 'RabbitDLP-Agent/1.1 (Windows; heartbeat)' -UseBasicParsing -TimeoutSec 20
    Add-Line ("Latido a la consola: HTTP {0} (correcto)" -f [int]$response.StatusCode)
  }
  catch {
    $status = 0
    try { $status = [int]$_.Exception.Response.StatusCode } catch { }
    if ($status -eq 404) {
      Add-Line 'Latido a la consola: HTTP 404'
      Add-Finding 'La consola respondió 404: el equipo fue revocado o la consola es anterior al latido. Si fue revocado, reinstala con una clave nueva.'
    }
    elseif ($status -eq 401 -or $status -eq 403) {
      Add-Line "Latido a la consola: HTTP $status"
      Add-Finding 'La consola rechazó la credencial del equipo: revócalo en DLP de endpoints y reinstala con una clave nueva.'
    }
    else {
      Add-Line ("Latido a la consola: sin respuesta ({0})" -f $_.Exception.Message)
      Add-Finding 'No hay conexión HTTPS con la consola: revisa red, proxy, VPN o el certificado.'
    }
  }
}
$config = $null

# ------------------------------------------------------------------ eventos y Wazuh
if (Test-Path -LiteralPath $eventsPath -PathType Leaf) {
  $recent = @(Get-Content -LiteralPath $eventsPath -Tail 400 -ErrorAction SilentlyContinue | ForEach-Object {
    try { $_ | ConvertFrom-Json } catch { }
  } | Where-Object { $_ })
  $summary = $recent | Group-Object { "$($_.event_type)/$($_.error_code)" } | Sort-Object Count -Descending | Select-Object -First 8
  Add-Line ("Eventos recientes del agente ({0} leídos):" -f $recent.Count)
  foreach ($group in $summary) { Add-Line ("  {0} × {1}" -f $group.Count, $group.Name.TrimEnd('/')) }
  $last = $recent | Select-Object -Last 1
  if ($last) { Add-Line ("  Último evento: {0} {1}" -f $last.observed_at, $last.event_type) }
}
else { Add-Line 'Eventos del agente: no hay archivo de eventos' }

$wazuh = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
Add-Line ("Agente Wazuh: {0}" -f $(if ($wazuh) { $wazuh.Status } else { 'no instalado' }))
if (-not $wazuh -or $wazuh.Status -ne 'Running') { Add-Finding 'El agente Wazuh no está en ejecución: los hallazgos no llegarán al SIEM.' }
$ossec = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
if ((Test-Path -LiteralPath $ossec) -and -not (Select-String -LiteralPath $ossec -SimpleMatch 'B89:FERRISPECTOR:BEGIN' -Quiet)) {
  Add-Finding 'Wazuh no está leyendo los eventos de RabbitDLP (falta el bloque B89 en ossec.conf).'
}

# ------------------------------------------------------------------ reparación
if ($Repair) {
  if (-not $task) { throw 'No hay tarea que reparar: reinstala RabbitDLP.' }
  $action = @($task.Actions)[0]
  $nativePowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  if (-not [Environment]::Is64BitProcess) { $nativePowerShell = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }
  $newAction = New-ScheduledTaskAction -Execute $nativePowerShell -Argument $action.Arguments
  $triggers = @(
    (New-ScheduledTaskTrigger -AtStartup),
    (New-ScheduledTaskTrigger -Once -At ([DateTime]::Now.AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 5))
  )
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
  $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  Stop-ScheduledTask -TaskName $task.TaskName -ErrorAction SilentlyContinue
  Register-ScheduledTask -TaskName $task.TaskName -Action $newAction -Trigger $triggers -Principal $principal -Settings $settings `
    -Description $task.Description -Force | Out-Null
  Start-ScheduledTask -TaskName $task.TaskName
  Start-Sleep -Seconds 5
  Add-Line ("Reparación: tarea {0} registrada de nuevo y estado {1}." -f $task.TaskName, (Get-ScheduledTask -TaskName $task.TaskName).State)
}

Add-Line ''
if ($findings.Count -eq 0) { Add-Line 'Resultado: no se encontraron problemas.' }
else {
  Add-Line 'Problemas encontrados:'
  foreach ($finding in $findings) { Add-Line ("  - $finding") }
}

$output = Join-Path ([Environment]::GetFolderPath('CommonDocuments')) 'RabbitDLP-diagnostico.txt'
try {
  [IO.File]::WriteAllLines($output, $report, (New-Object Text.UTF8Encoding($true)))
  Write-Output "Informe guardado en $output"
}
catch { Write-Warning "No se pudo guardar el informe en ${output}: $($_.Exception.Message)" }
