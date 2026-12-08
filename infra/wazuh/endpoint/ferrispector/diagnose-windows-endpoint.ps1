<#
.SYNOPSIS
  Diagnóstico de RabbitDLP en un equipo Windows, con ventana o en texto.

.DESCRIPTION
  Solo lectura por defecto. Revisa la tarea programada, el proceso del agente, la configuración (sin
  mostrar la credencial), las carpetas vigiladas, el motor y las reglas, una prueba de arranque del
  agente, el latido contra la consola, los últimos eventos, el agente Wazuh y el último error de
  instalación. Con -Repair vuelve a registrar la tarea RabbitDLP (PowerShell de 64 bits, arranque con
  batería, vigilancia cada 5 minutos) y la inicia; no toca la credencial ni la política.

  Con -Gui abre una ventana (es lo que usa el acceso «Diagnosticar RabbitDLP» del menú Inicio) y
  pide elevación si hace falta. Sin -Gui escribe el informe en la consola:
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\diagnose-windows-endpoint.ps1
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\diagnose-windows-endpoint.ps1 -Repair

  El informe se guarda también en %PUBLIC%\Documents\RabbitDLP-diagnostico.txt para compartirlo
  con el SOC. Nunca incluye la credencial del equipo ni rutas de archivos analizados.
#>
[CmdletBinding()]
param(
  [switch] $Repair,
  [switch] $Gui
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$identity = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  if ($Gui) {
    # The shortcut runs as the signed-in user: ask Windows for elevation and reopen the window.
    $nativePowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not [Environment]::Is64BitProcess) { $nativePowerShell = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }
    try {
      Start-Process -FilePath $nativePowerShell -Verb RunAs -WindowStyle Hidden -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', "`"$PSCommandPath`"", '-Gui')
    }
    catch {
      Add-Type -AssemblyName System.Windows.Forms
      [void][Windows.Forms.MessageBox]::Show(
        'El diagnóstico de RabbitDLP necesita permisos de administrador para leer la configuración y la tarea del agente.',
        'Diagnóstico de RabbitDLP', 'OK', 'Warning')
    }
    exit 0
  }
  throw 'Ejecuta este diagnóstico desde Windows PowerShell como administrador: la configuración y la tarea de RabbitDLP solo son legibles para SYSTEM y Administradores.'
}

$script:DataRoot = Join-Path $env:ProgramData 'B89\Ferrispector'
$script:ConfigPath = Join-Path $script:DataRoot 'config.json'
$script:EventsPath = Join-Path $script:DataRoot 'events.jsonl'
$script:InstallErrorPath = Join-Path $env:ProgramData 'B89\RabbitDLP\Logs\install-last-error.txt'
$script:ReportPath = Join-Path ([Environment]::GetFolderPath('CommonDocuments')) 'RabbitDLP-diagnostico.txt'
$script:NativePowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not [Environment]::Is64BitProcess) { $script:NativePowerShell = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }

# ------------------------------------------------------------------------------ comprobaciones
# Each check is: Area, Status (ok | warn | fail | info), Summary (one line) and Fix (what to do).
function New-Check([string] $Area, [string] $Status, [string] $Summary, [string] $Fix = '') {
  [pscustomobject]@{ Area = $Area; Status = $Status; Summary = $Summary; Fix = $Fix }
}

function Get-RabbitDlpTask {
  $task = Get-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction SilentlyContinue
  if (-not $task) { $task = Get-ScheduledTask -TaskName 'B89 Ferrispector' -ErrorAction SilentlyContinue }
  $task
}

function Invoke-RabbitDlpDiagnosis {
  $checks = [Collections.Generic.List[object]]::new()

  # Tarea programada
  $task = Get-RabbitDlpTask
  if (-not $task) {
    $checks.Add((New-Check 'Tarea programada' 'fail' 'No existe la tarea RabbitDLP: el agente no se inicia con Windows.' 'Reinstala RabbitDLP con el instalador actual de la consola B89.'))
  }
  else {
    $info = Get-ScheduledTaskInfo -TaskName $task.TaskName -ErrorAction SilentlyContinue
    $action = @($task.Actions)[0]
    $problems = [Collections.Generic.List[string]]::new()
    if ($task.TaskName -ne 'RabbitDLP') { $problems.Add('es la tarea heredada «B89 Ferrispector»') }
    if ($task.State -eq 'Disabled') { $problems.Add('está deshabilitada') }
    if ($task.Settings.DisallowStartIfOnBatteries -or $task.Settings.StopIfGoingOnBatteries) { $problems.Add('no corre con batería') }
    if ([string]$action.Execute -match '(?i)\\SysWOW64\\') { $problems.Add('usa PowerShell de 32 bits') }
    if (@($task.Triggers | Where-Object { $_.Repetition -and $_.Repetition.Interval }).Count -eq 0) { $problems.Add('solo arranca al iniciar Windows') }
    $result = if ($info) { '0x{0:X}' -f [uint32]$info.LastTaskResult } else { 'desconocido' }
    $summary = "Estado $($task.State) · última ejecución $($info.LastRunTime) · resultado $result"
    if ($problems.Count) {
      $checks.Add((New-Check 'Tarea programada' 'fail' ("$summary. La tarea " + ($problems -join ', ') + '.') 'Pulsa «Reparar tarea» (o usa -Repair). Si es la tarea heredada, reinstala RabbitDLP.'))
    }
    else { $checks.Add((New-Check 'Tarea programada' 'ok' $summary)) }
  }

  # Proceso del agente
  $running = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { [string]$_.CommandLine -match '(?i)ferrispector\.ps1' -and [string]$_.CommandLine -match '(?i)-Mode\s+Watch' })
  if ($running.Count) { $checks.Add((New-Check 'Agente en ejecución' 'ok' "En ejecución (PID $($running[0].ProcessId)).")) }
  else { $checks.Add((New-Check 'Agente en ejecución' 'fail' 'El agente no está en ejecución en este momento.' 'Revisa «Prueba de arranque» para ver por qué se detiene; luego pulsa «Reparar tarea».')) }

  # Configuración
  $config = $null
  $runner = $null
  if (-not (Test-Path -LiteralPath $script:ConfigPath -PathType Leaf)) {
    $checks.Add((New-Check 'Configuración' 'fail' 'Falta la configuración del agente.' 'Revoca el equipo en DLP de endpoints y reinstala con una clave nueva.'))
  }
  else {
    try { $config = Get-Content -LiteralPath $script:ConfigPath -Raw | ConvertFrom-Json }
    catch { $checks.Add((New-Check 'Configuración' 'fail' 'La configuración no se puede leer (JSON dañado).' 'Revoca el equipo y reinstala con una clave nueva.')) }
  }
  if ($config) {
    $hasCredential = [string]$config.agent_credential -match '^[A-Za-z0-9_-]{40,64}$'
    $summary = "Versión $($config.schema_version) · consola $($config.control_plane_url) · agente $($config.agent_id)"
    if (-not $hasCredential) { $checks.Add((New-Check 'Configuración' 'fail' "$summary · sin credencial." 'Revoca el equipo y reinstala con una clave nueva.')) }
    elseif ($config.schema_version -ne 2) { $checks.Add((New-Check 'Configuración' 'fail' "$summary · formato antiguo." 'Reinstala con el instalador actual y una clave nueva.')) }
    else { $checks.Add((New-Check 'Configuración' 'ok' "$summary · credencial presente.")) }

    $roots = @($config.watch_roots)
    $missing = @($roots | Where-Object { -not (Test-Path -LiteralPath ([string]$_) -PathType Container) })
    $wholeDisk = @($roots | Where-Object { [string]$_ -match '^[A-Za-z]:\\?$' })
    $rootList = ($roots | ForEach-Object { [string]$_ }) -join '; '
    if ($roots.Count -eq 0) { $checks.Add((New-Check 'Carpetas vigiladas' 'fail' 'No hay carpetas aprobadas.' 'Reinstala eligiendo al menos una carpeta.')) }
    elseif ($missing.Count) { $checks.Add((New-Check 'Carpetas vigiladas' 'warn' ("No existen: " + ($missing -join '; ') + '. El agente sigue conectado y reintenta cada minuto.') 'Crea la carpeta, conecta la unidad o reinstala eligiendo carpetas que existan.')) }
    elseif ($wholeDisk.Count) { $checks.Add((New-Check 'Carpetas vigiladas' 'warn' "$rootList. Vigilar un disco completo hace que cada revisión tarde mucho." 'Reinstala eligiendo solo las carpetas aprobadas (Documentos, una carpeta de OneDrive…).')) }
    else { $checks.Add((New-Check 'Carpetas vigiladas' 'ok' $rootList)) }

    $rules = [string]$config.rules_path
    $release = if ($rules) { Split-Path -Parent (Split-Path -Parent $rules) } else { $null }
    $engine = if ($release) { Join-Path $release 'bin\yr.exe' } else { $null }
    $runner = if ($release) { Join-Path $release 'ferrispector.ps1' } else { $null }
    $missingFiles = @(@($rules, $engine, $runner) | Where-Object { -not $_ -or -not (Test-Path -LiteralPath $_ -PathType Leaf) })
    if ($missingFiles.Count) { $checks.Add((New-Check 'Motor y reglas' 'fail' ('Faltan archivos: ' + ($missingFiles -join '; ')) 'Reinstala RabbitDLP con el instalador actual.')) }
    elseif ($rules -match '(?i)Program Files \(x86\)') { $checks.Add((New-Check 'Motor y reglas' 'warn' 'El motor quedó en «Program Files (x86)» (instalador antiguo de 32 bits).' 'Reinstala con el instalador actual.')) }
    else { $checks.Add((New-Check 'Motor y reglas' 'ok' "Motor YARA-X y reglas en $release")) }

    if ($runner -and (Test-Path -LiteralPath $runner -PathType Leaf)) {
      $runnerText = Get-Content -LiteralPath $runner -Raw
      $outdated = [Collections.Generic.List[string]]::new()
      if ($runnerText -notmatch 'AllowEmptyCollection') { $outdated.Add('no aplica una política vacía') }
      if ($runnerText -notmatch '/api/dlp/agent/heartbeat') { $outdated.Add('no envía latidos') }
      elseif ($runnerText -notmatch 'UserAgent') { $outdated.Add('su latido no envía User-Agent y el balanceador lo rechaza') }
      if ($outdated.Count) { $checks.Add((New-Check 'Versión del agente' 'fail' ('Agente antiguo: ' + ($outdated -join ', ') + '.') 'Descarga el instalador actual desde la consola y ejecútalo: actualiza sin pedir una clave nueva.')) }
      else { $checks.Add((New-Check 'Versión del agente' 'ok' 'Agente actual (latido con User-Agent y política vacía admitida).')) }

      # Prueba de arranque: the same validation the scheduled task runs before watching.
      if ($runnerText -match "'Check'") {
        $output = @(& $script:NativePowerShell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $runner -Mode Check -ConfigPath $script:ConfigPath 2>&1 | ForEach-Object { [string]$_ })
        if ($LASTEXITCODE -eq 0 -and ($output -match '^RABBITDLP_CHECK_OK')) { $checks.Add((New-Check 'Prueba de arranque' 'ok' 'El agente valida su configuración, motor, reglas y catálogo sin errores.')) }
        else {
          $reason = (@($output | Where-Object { $_ -and $_ -notmatch '^\s*(\+|At |En |CategoryInfo|FullyQualifiedErrorId)' }) | Select-Object -First 3) -join ' '
          $checks.Add((New-Check 'Prueba de arranque' 'fail' "El agente se detiene al arrancar: $reason" 'Corrige la causa indicada o reinstala con el instalador actual. Comparte este informe con el SOC si no está claro.'))
        }
      }
      else { $checks.Add((New-Check 'Prueba de arranque' 'info' 'El agente instalado es anterior a la prueba de arranque.' 'Actualiza con el instalador actual para obtener esta comprobación.')) }
    }

    # Conexión con la consola
    if ($config.control_plane_url -and $hasCredential) {
      $uri = ([string]$config.control_plane_url).TrimEnd('/') + '/api/dlp/agent/heartbeat'
      try {
        $response = Invoke-WebRequest -Method Post -Uri $uri -Headers @{ Authorization = "Bearer $($config.agent_credential)" } -UserAgent 'RabbitDLP-Agent/1.1 (Windows; diagnostic)' -UseBasicParsing -TimeoutSec 15
        $checks.Add((New-Check 'Conexión con la consola' 'ok' "Latido aceptado (HTTP $([int]$response.StatusCode))."))
      }
      catch {
        $status = 0
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        if ($status -eq 404) { $checks.Add((New-Check 'Conexión con la consola' 'fail' 'HTTP 404: el equipo fue revocado o la consola es anterior al latido.' 'Si fue revocado, reinstala con una clave nueva.')) }
        elseif ($status -eq 401 -or $status -eq 403) { $checks.Add((New-Check 'Conexión con la consola' 'fail' "HTTP ${status}: la consola rechazó la credencial del equipo." 'Revoca el equipo en DLP de endpoints y reinstala con una clave nueva.')) }
        elseif ($status) { $checks.Add((New-Check 'Conexión con la consola' 'warn' "La consola respondió HTTP $status." 'Vuelve a probar en unos minutos; si persiste, comparte el informe con el SOC.')) }
        else { $checks.Add((New-Check 'Conexión con la consola' 'fail' ('Sin respuesta: ' + $_.Exception.Message) 'Revisa red, proxy, VPN o la inspección TLS hacia la URL de la consola.')) }
      }
    }
    $config = $null
  }

  # Eventos del agente
  if (Test-Path -LiteralPath $script:EventsPath -PathType Leaf) {
    $recent = @(Get-Content -LiteralPath $script:EventsPath -Tail 400 -ErrorAction SilentlyContinue | ForEach-Object {
        try { $_ | ConvertFrom-Json } catch { }
      } | Where-Object { $_ })
    $errors = @($recent | Where-Object { [string]$_.event_type -match 'error|unavailable' })
    $groups = ($errors | Group-Object { "$($_.event_type) $($_.error_code)".Trim() } | Sort-Object Count -Descending | Select-Object -First 4 |
        ForEach-Object { "$($_.Count)× $($_.Name)" }) -join '; '
    $last = $recent | Select-Object -Last 1
    $lastText = if ($last) { "último $($last.observed_at) ($($last.event_type))" } else { 'sin eventos' }
    if ($errors.Count) { $checks.Add((New-Check 'Eventos' 'warn' "$($recent.Count) eventos leídos, $lastText. Errores: $groups" 'POLICY_UNAVAILABLE o HEARTBEAT_UNAVAILABLE indican problemas de red con la consola; WATCH_ROOT_MISSING, una carpeta que no existe.')) }
    else { $checks.Add((New-Check 'Eventos' 'ok' "$($recent.Count) eventos leídos, $lastText, sin errores.")) }
  }
  else { $checks.Add((New-Check 'Eventos' 'info' 'Aún no hay archivo de eventos (el agente no ha arrancado nunca).')) }

  # Wazuh
  $wazuh = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
  $ossec = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
  if (-not $wazuh) { $checks.Add((New-Check 'Agente Wazuh' 'fail' 'Wazuh no está instalado: los hallazgos no llegan al SIEM.' 'Instala y conecta el agente Wazuh y vuelve a ejecutar el instalador de RabbitDLP.')) }
  elseif ($wazuh.Status -ne 'Running') { $checks.Add((New-Check 'Agente Wazuh' 'fail' "El servicio Wazuh está $($wazuh.Status)." 'Inicia el servicio «Wazuh» (WazuhSvc) en Servicios.')) }
  elseif ((Test-Path -LiteralPath $ossec) -and -not (Select-String -LiteralPath $ossec -SimpleMatch 'B89:FERRISPECTOR:BEGIN' -Quiet)) {
    $checks.Add((New-Check 'Agente Wazuh' 'fail' 'Wazuh no lee los eventos de RabbitDLP (falta el bloque B89 en ossec.conf).' 'Ejecuta de nuevo el instalador de RabbitDLP.'))
  }
  else { $checks.Add((New-Check 'Agente Wazuh' 'ok' 'En ejecución y leyendo los eventos de RabbitDLP.')) }

  # Energía
  $battery = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($battery) {
    $onAc = [int]$battery.BatteryStatus -ne 1
    $checks.Add((New-Check 'Energía' 'info' ("Portátil con batería al {0}% ({1})." -f $battery.EstimatedChargeRemaining, $(if ($onAc) { 'conectado a la corriente' } else { 'usando batería' }))))
  }
  else { $checks.Add((New-Check 'Energía' 'info' 'Equipo de escritorio (sin batería).')) }

  # Último error de instalación
  if (Test-Path -LiteralPath $script:InstallErrorPath -PathType Leaf) {
    $item = Get-Item -LiteralPath $script:InstallErrorPath
    $text = (Get-Content -LiteralPath $script:InstallErrorPath -TotalCount 6 -ErrorAction SilentlyContinue) -join ' '
    if ($text.Length -gt 400) { $text = $text.Substring(0, 400) + '…' }
    $checks.Add((New-Check 'Última instalación' 'warn' ("Falló el {0:yyyy-MM-dd HH:mm}: {1}" -f $item.LastWriteTime, $text) 'Si ya se resolvió, ignora este aviso; el archivo se borra en la próxima instalación correcta.'))
  }
  else { $checks.Add((New-Check 'Última instalación' 'ok' 'Sin errores de instalación registrados.')) }

  $checks
}

function Format-RabbitDlpReport($Checks) {
  $label = @{ ok = 'OK'; warn = 'AVISO'; fail = 'PROBLEMA'; info = 'INFO' }
  $lines = [Collections.Generic.List[string]]::new()
  $lines.Add("RabbitDLP · diagnóstico de $env:COMPUTERNAME · $([DateTime]::Now.ToString('yyyy-MM-dd HH:mm:ss zzz'))")
  $lines.Add(('Windows {0} · PowerShell {1}' -f [Environment]::OSVersion.Version, $PSVersionTable.PSVersion))
  $lines.Add('')
  foreach ($check in $Checks) {
    $lines.Add(('[{0}] {1}: {2}' -f $label[$check.Status], $check.Area, $check.Summary))
    if ($check.Fix -and $check.Status -in @('warn', 'fail')) { $lines.Add("         Cómo resolverlo: $($check.Fix)") }
  }
  $failed = @($Checks | Where-Object Status -EQ 'fail').Count
  $warned = @($Checks | Where-Object Status -EQ 'warn').Count
  $lines.Add('')
  $lines.Add($(if ($failed + $warned -eq 0) { 'Resultado: no se encontraron problemas.' } else { "Resultado: $failed problemas y $warned avisos." }))
  $lines
}

function Save-RabbitDlpReport($Lines, [string] $Path = $script:ReportPath) {
  [IO.File]::WriteAllLines($Path, [string[]]$Lines, (New-Object Text.UTF8Encoding($true)))
  $Path
}

function Repair-RabbitDlpTask {
  $task = Get-RabbitDlpTask
  if (-not $task) { throw 'No hay tarea que reparar: reinstala RabbitDLP.' }
  $action = @($task.Actions)[0]
  $newAction = New-ScheduledTaskAction -Execute $script:NativePowerShell -Argument $action.Arguments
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
  "Tarea $($task.TaskName) registrada de nuevo; estado $((Get-ScheduledTask -TaskName $task.TaskName).State)."
}

# ------------------------------------------------------------------------------ modo texto
if (-not $Gui) {
  $repairNote = $null
  if ($Repair) { $repairNote = Repair-RabbitDlpTask }
  $lines = [Collections.Generic.List[string]]::new()
  $lines.AddRange([string[]]@(Format-RabbitDlpReport (Invoke-RabbitDlpDiagnosis)))
  if ($repairNote) { $lines.Insert(2, "Reparación: $repairNote") }
  $lines | ForEach-Object { Write-Output $_ }
  try { Write-Output ("Informe guardado en " + (Save-RabbitDlpReport $lines)) }
  catch { Write-Warning "No se pudo guardar el informe en $($script:ReportPath): $($_.Exception.Message)" }
  return
}

# ------------------------------------------------------------------------------ ventana
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()

$palette = @{
  brand = [Drawing.Color]::FromArgb(76, 59, 207); ink = [Drawing.Color]::FromArgb(28, 28, 36)
  muted = [Drawing.Color]::FromArgb(96, 98, 112); surface = [Drawing.Color]::FromArgb(247, 247, 251)
  ok = [Drawing.Color]::FromArgb(22, 128, 61); warn = [Drawing.Color]::FromArgb(180, 108, 0)
  fail = [Drawing.Color]::FromArgb(196, 40, 40); info = [Drawing.Color]::FromArgb(70, 90, 140)
  okBg = [Drawing.Color]::FromArgb(230, 245, 235); warnBg = [Drawing.Color]::FromArgb(253, 243, 224)
  failBg = [Drawing.Color]::FromArgb(252, 232, 232)
}
$statusText = @{ ok = 'Correcto'; warn = 'Aviso'; fail = 'Problema'; info = 'Información' }
$font = New-Object Drawing.Font('Segoe UI', 10)
$bold = New-Object Drawing.Font('Segoe UI Semibold', 10)

$form = New-Object Windows.Forms.Form
$form.Text = 'Diagnóstico de RabbitDLP'
$form.StartPosition = 'CenterScreen'
$form.Size = New-Object Drawing.Size(900, 680)
$form.MinimumSize = New-Object Drawing.Size(720, 520)
$form.Font = $font
$form.BackColor = [Drawing.Color]::White
$iconPath = Join-Path $PSScriptRoot 'rabbitdlp.ico'
if (Test-Path -LiteralPath $iconPath) { $form.Icon = New-Object Drawing.Icon($iconPath) }

$header = New-Object Windows.Forms.Panel
$header.Dock = 'Top'; $header.Height = 78; $header.BackColor = $palette.brand
$title = New-Object Windows.Forms.Label
$title.Text = 'Diagnóstico de RabbitDLP'; $title.ForeColor = [Drawing.Color]::White
$title.Font = New-Object Drawing.Font('Segoe UI Semibold', 15); $title.AutoSize = $true; $title.Location = New-Object Drawing.Point(20, 12)
$subtitle = New-Object Windows.Forms.Label
$subtitle.ForeColor = [Drawing.Color]::FromArgb(225, 222, 255); $subtitle.AutoSize = $true; $subtitle.Location = New-Object Drawing.Point(22, 46)
$header.Controls.AddRange(@($title, $subtitle))

$banner = New-Object Windows.Forms.Label
$banner.Dock = 'Top'; $banner.Height = 44; $banner.Padding = New-Object Windows.Forms.Padding(20, 0, 20, 0)
$banner.TextAlign = 'MiddleLeft'; $banner.Font = New-Object Drawing.Font('Segoe UI Semibold', 11)

$list = New-Object Windows.Forms.ListView
$list.View = 'Details'; $list.FullRowSelect = $true; $list.MultiSelect = $false; $list.HideSelection = $false
$list.HeaderStyle = 'Nonclickable'; $list.BorderStyle = 'None'; $list.Dock = 'Fill'
[void]$list.Columns.Add('Estado', 110)
[void]$list.Columns.Add('Comprobación', 190)
[void]$list.Columns.Add('Resultado', 540)

$detail = New-Object Windows.Forms.TextBox
$detail.Multiline = $true; $detail.ReadOnly = $true; $detail.ScrollBars = 'Vertical'; $detail.Dock = 'Bottom'; $detail.Height = 120
$detail.BackColor = $palette.surface; $detail.BorderStyle = 'None'; $detail.Font = $font

$buttons = New-Object Windows.Forms.FlowLayoutPanel
$buttons.Dock = 'Bottom'; $buttons.Height = 56; $buttons.FlowDirection = 'RightToLeft'; $buttons.Padding = New-Object Windows.Forms.Padding(12, 10, 12, 10)
$buttons.BackColor = $palette.surface
function New-Button([string] $Text, [bool] $Primary = $false) {
  $button = New-Object Windows.Forms.Button
  $button.Text = $Text; $button.AutoSize = $true; $button.Height = 34; $button.Padding = New-Object Windows.Forms.Padding(10, 0, 10, 0)
  $button.FlatStyle = 'Flat'; $button.Margin = New-Object Windows.Forms.Padding(6, 0, 0, 0)
  if ($Primary) { $button.BackColor = $palette.brand; $button.ForeColor = [Drawing.Color]::White; $button.FlatAppearance.BorderSize = 0 }
  else { $button.BackColor = [Drawing.Color]::White; $button.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(200, 200, 210) }
  $button
}
$closeButton = New-Button 'Cerrar'
$rerunButton = New-Button 'Volver a comprobar' $true
$repairButton = New-Button 'Reparar tarea'
$saveButton = New-Button 'Guardar informe…'
$copyButton = New-Button 'Copiar informe'
$buttons.Controls.AddRange(@($closeButton, $rerunButton, $repairButton, $saveButton, $copyButton))

$form.Controls.Add($list)
$form.Controls.Add($detail)
$form.Controls.Add($buttons)
$form.Controls.Add($banner)
$form.Controls.Add($header)

$script:Checks = @()
$script:Lines = @()

function Show-Detail {
  if ($list.SelectedItems.Count -eq 0) { $detail.Text = 'Selecciona una comprobación para ver el detalle y cómo resolverlo.'; return }
  $check = $list.SelectedItems[0].Tag
  $text = "$($check.Area) · $($statusText[$check.Status])`r`n$($check.Summary)"
  if ($check.Fix) { $text += "`r`n`r`nCómo resolverlo: $($check.Fix)" }
  $detail.Text = $text
}

function Update-Diagnosis {
  $form.UseWaitCursor = $true
  $banner.BackColor = $palette.surface; $banner.ForeColor = $palette.muted; $banner.Text = 'Comprobando RabbitDLP en este equipo…'
  $list.Items.Clear(); $detail.Text = ''
  foreach ($button in @($rerunButton, $repairButton, $saveButton, $copyButton)) { $button.Enabled = $false }
  [Windows.Forms.Application]::DoEvents()
  try {
    $script:Checks = @(Invoke-RabbitDlpDiagnosis)
    $script:Lines = @(Format-RabbitDlpReport $script:Checks)
    try { [void](Save-RabbitDlpReport $script:Lines) } catch { }
  }
  catch {
    $script:Checks = @(New-Check 'Diagnóstico' 'fail' ("El diagnóstico no terminó: " + $_.Exception.Message) 'Comparte esta pantalla con el SOC.')
    $script:Lines = @(Format-RabbitDlpReport $script:Checks)
  }
  $order = @{ fail = 0; warn = 1; ok = 2; info = 3 }
  foreach ($check in ($script:Checks | Sort-Object { $order[$_.Status] })) {
    $item = New-Object Windows.Forms.ListViewItem(('●  ' + $statusText[$check.Status]))
    $item.UseItemStyleForSubItems = $false
    $item.ForeColor = $palette[$check.Status]; $item.Font = $bold
    [void]$item.SubItems.Add($check.Area)
    [void]$item.SubItems.Add($check.Summary)
    $item.Tag = $check
    [void]$list.Items.Add($item)
  }
  $failed = @($script:Checks | Where-Object Status -EQ 'fail').Count
  $warned = @($script:Checks | Where-Object Status -EQ 'warn').Count
  if ($failed) { $banner.BackColor = $palette.failBg; $banner.ForeColor = $palette.fail; $banner.Text = "✖  $failed $(if ($failed -eq 1) { 'problema impide' } else { 'problemas impiden' }) que RabbitDLP proteja este equipo. $(if ($failed -eq 1) { 'Selecciónalo para ver cómo resolverlo.' } else { 'Selecciónalos para ver cómo resolverlos.' })" }
  elseif ($warned) { $banner.BackColor = $palette.warnBg; $banner.ForeColor = $palette.warn; $banner.Text = "▲  RabbitDLP funciona, con $warned $(if ($warned -eq 1) { 'aviso' } else { 'avisos' }) que conviene revisar." }
  else { $banner.BackColor = $palette.okBg; $banner.ForeColor = $palette.ok; $banner.Text = '✔  RabbitDLP funciona correctamente en este equipo.' }
  $subtitle.Text = "$env:COMPUTERNAME · comprobado el $([DateTime]::Now.ToString('dd/MM/yyyy HH:mm'))"
  foreach ($button in @($rerunButton, $saveButton, $copyButton)) { $button.Enabled = $true }
  $repairButton.Enabled = [bool](Get-RabbitDlpTask)
  if ($list.Items.Count) { $list.Items[0].Selected = $true }
  Show-Detail
  $form.UseWaitCursor = $false
}

$list.Add_SelectedIndexChanged({ Show-Detail })
$list.Add_Resize({ $list.Columns[2].Width = [Math]::Max(240, $list.ClientSize.Width - $list.Columns[0].Width - $list.Columns[1].Width - 4) })
$closeButton.Add_Click({ $form.Close() })
$rerunButton.Add_Click({ Update-Diagnosis })
$copyButton.Add_Click({
    [Windows.Forms.Clipboard]::SetText(($script:Lines -join "`r`n"))
    $banner.Text = 'Informe copiado. Pégalo en el ticket o mensaje para el SOC (no contiene la credencial del equipo).'
  })
$saveButton.Add_Click({
    $dialog = New-Object Windows.Forms.SaveFileDialog
    $dialog.Filter = 'Texto (*.txt)|*.txt'; $dialog.FileName = "RabbitDLP-diagnostico-$env:COMPUTERNAME.txt"
    $dialog.InitialDirectory = [Environment]::GetFolderPath('Desktop')
    if ($dialog.ShowDialog($form) -eq 'OK') {
      try { [void](Save-RabbitDlpReport $script:Lines $dialog.FileName); $banner.Text = "Informe guardado en $($dialog.FileName)" }
      catch { [void][Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'No se pudo guardar', 'OK', 'Error') }
    }
  })
$repairButton.Add_Click({
    $answer = [Windows.Forms.MessageBox]::Show($form,
      'Se volverá a registrar la tarea RabbitDLP con la configuración recomendada y se iniciará. No cambia la credencial, las carpetas ni la política. ¿Continuar?',
      'Reparar tarea', 'YesNo', 'Question')
    if ($answer -ne 'Yes') { return }
    try {
      $form.UseWaitCursor = $true; [Windows.Forms.Application]::DoEvents()
      $note = Repair-RabbitDlpTask
      [void][Windows.Forms.MessageBox]::Show($form, $note, 'Reparar tarea', 'OK', 'Information')
    }
    catch { [void][Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'No se pudo reparar', 'OK', 'Error') }
    Update-Diagnosis
  })
$form.Add_Shown({ $form.Activate(); Update-Diagnosis })
[void]$form.ShowDialog()
