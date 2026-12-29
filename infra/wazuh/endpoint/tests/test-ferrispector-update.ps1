<#
  Prueba sin privilegios de la autoactualización de ferrispector.ps1: oferta válida o no, instalación
  completa en una carpeta de releases nueva, cambio de config.json y de la tarea, y fallos (SHA-256,
  hashes del manifiesto, comprobación de arranque) que dejan intacta la instalación vigente.
  Carga solo las funciones por AST; la descarga, la tarea programada y Start-Process son dobles.
  powershell -NoProfile -ExecutionPolicy Bypass -File infra/wazuh/endpoint/tests/test-ferrispector-update.ps1
#>
param([string]$Script = (Join-Path (Split-Path -Parent $PSScriptRoot) 'ferrispector/ferrispector.ps1'))
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
foreach ($st in $ast.EndBlock.Statements) {
  $t = $st.Extent.Text
  if ($t -match '^\$script:(FerrispectorLimits|StorageFlags|UpdateRequiredFiles|UpdateRetryAt|RestartForUpdate) =') { . ([scriptblock]::Create($t)) }
}

$tmp = Join-Path $env:TEMP ('fsp-update-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $tmp | Out-Null
try {
  $releases = Join-Path $tmp 'Program Files\B89\RabbitDLP\releases'
  $current = Join-Path $releases 'yara-x-1.24.0-x64-0000000000000000'
  New-Item -ItemType Directory $current -Force | Out-Null
  $script:AgentRoot = $current
  $script:AgentVersion = '1.2.0'
  $script:AgentPlatform = 'windows-x64'
  $script:ControlPlaneUrl = 'https://soc.example.test'
  $script:DataRoot = Join-Path $tmp 'ProgramData'
  New-Item -ItemType Directory $script:DataRoot | Out-Null
  $script:EventPath = Join-Path $script:DataRoot 'events.jsonl'
  $script:FerrispectorConfig = [pscustomobject]@{}
  $ConfigPath = Join-Path $script:DataRoot 'config.json'
  $originalConfig = [ordered]@{ schema_version = 2; rules_path = "$current\policy\dlp-rules.yarc"; fingerprints_path = "$current\policy\fingerprints.sha256"; events_path = $script:EventPath; agent_credential = 'x' * 43 }
  $originalConfig | ConvertTo-Json | Set-Content -LiteralPath $ConfigPath -Encoding utf8
  $originalText = Get-Content -LiteralPath $ConfigPath -Raw
  function Get-Events { @(Get-Content -LiteralPath $script:EventPath -ErrorAction SilentlyContinue | ForEach-Object { $_ | ConvertFrom-Json }) }
  function Get-Sha([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

  # Paquete sintético con el formato real; -CheckExit controla la comprobación de arranque del agente nuevo.
  function New-Package([string]$Name, [int]$CheckExit = 0, [switch]$TamperRules, [string]$Version = '1.3.0') {
    $root = Join-Path $tmp "src-$Name"
    New-Item -ItemType Directory (Join-Path $root 'bin'), (Join-Path $root 'policy') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $root 'bin\yr.exe'), "engine $Name")
    [IO.File]::WriteAllText((Join-Path $root 'policy\dlp-rules.yarc'), "rules $Name")
    [IO.File]::WriteAllText((Join-Path $root 'policy\fingerprints.sha256'), "# none`n")
    [IO.File]::WriteAllText((Join-Path $root 'ferrispector.ps1'), "param(`$Mode, `$ConfigPath) if (`$Mode -eq 'Check') { Write-Output 'RABBITDLP_CHECK_OK'; exit $CheckExit }")
    foreach ($n in 'rabbitdlp-device-control.ps1', 'rabbitdlp-quarantine.ps1', 'rabbitdlp-protect.ps1', 'rabbitdlp-clipboard-guard.ps1', 'restore-quarantined-file.ps1') { [IO.File]::WriteAllText((Join-Path $root $n), '# ok') }
    [IO.File]::WriteAllText((Join-Path $root 'THIRD-PARTY-NOTICES.txt'), 'YARA-X Authors')
    $manifest = [ordered]@{
      productVersion = $Version; platform = 'windows-x64'; engineVersion = '1.25.0'
      engineBinarySha256 = Get-Sha (Join-Path $root 'bin\yr.exe')
      rulesSha256 = Get-Sha (Join-Path $root 'policy\dlp-rules.yarc')
      fingerprintCatalogSha256 = Get-Sha (Join-Path $root 'policy\fingerprints.sha256')
    }
    $manifest | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'manifest.json') -Encoding utf8
    if ($TamperRules) { [IO.File]::WriteAllText((Join-Path $root 'policy\dlp-rules.yarc'), 'tampered') }
    $zip = Join-Path $tmp "$Name.zip"
    Compress-Archive -Path (Join-Path $root '*') -DestinationPath $zip
    return $zip
  }

  # Dobles: la descarga copia el ZIP preparado; la tarea y el relanzamiento solo se registran.
  $script:ServedZip = $null
  $script:TaskArguments = $null
  $script:Relaunched = 0
  function Invoke-WebRequest { param($Uri, $Headers, $OutFile, [switch]$UseBasicParsing, $TimeoutSec) if ($Uri -ne 'https://soc.example.test/api/dlp/agent/package') { throw 'bad uri' }; Copy-Item -LiteralPath $script:ServedZip -Destination $OutFile }
  function New-ScheduledTaskAction { param($Execute, $Argument) [pscustomobject]@{ Execute = $Execute; Arguments = $Argument } }
  function Set-ScheduledTask { param($TaskName, $Action) $script:TaskArguments = $Action.Arguments }
  function Start-Process { $script:Relaunched++ }
  $headers = @{ Authorization = 'Bearer test' }
  function Offer([string]$Zip, [string]$Version = '1.3.0', [string]$Platform = 'windows-x64') {
    [pscustomobject]@{ productVersion = $Version; platform = $Platform; packageSha256 = (Get-Sha $Zip); downloadPath = '/api/dlp/agent/package' }
  }

  # 1. Ofertas que no se aceptan: misma versión, anterior, otra plataforma, ruta distinta.
  $good = New-Package 'good'
  if (Test-FerrispectorUpdateOffer (Offer $good '1.2.0')) { throw 'la misma versión no se instala' }
  if (Test-FerrispectorUpdateOffer (Offer $good '1.1.9')) { throw 'nunca se degrada' }
  if (Test-FerrispectorUpdateOffer (Offer $good '1.3.0' 'windows-arm64')) { throw 'otra plataforma no se instala' }
  $odd = Offer $good; $odd.downloadPath = 'https://evil.example/pkg'
  if (Test-FerrispectorUpdateOffer $odd) { throw 'la descarga solo viene de la API' }
  if ((Compare-FerrispectorVersion '1.10.0' '1.9.0') -le 0 -or (Compare-FerrispectorVersion '1.3.0-rc.1' '1.3.0') -ge 0) { throw 'comparación SemVer incorrecta' }

  # 2. SHA-256 del ZIP distinto al ofrecido: falla, no cambia nada y espera 6 h para reintentar.
  $script:ServedZip = New-Package 'other'
  if (Invoke-FerrispectorUpdate -Offer (Offer $good) -Headers $headers) { throw 'un ZIP con otro SHA-256 no se instala' }
  $failed = (Get-Events)[-1]
  if ($failed.event_type -ne 'update_failed' -or $failed.error_code -ne 'UPDATE_SHA256_MISMATCH') { throw "fallo esperado por SHA-256: $($failed | ConvertTo-Json -Compress)" }
  if ((Get-Content -LiteralPath $ConfigPath -Raw) -ne $originalText) { throw 'la configuración no debe cambiar' }
  $before = (Get-Events).Count
  if (Invoke-FerrispectorUpdate -Offer (Offer $good) -Headers $headers) { throw 'durante la espera no se reintenta' }
  if ((Get-Events).Count -ne $before) { throw 'durante la espera no hay eventos nuevos' }
  $script:UpdateRetryAt = [DateTime]::MinValue

  # 3. Hash del manifiesto que no coincide: falla sin dejar una carpeta de release.
  $tampered = New-Package 'tampered' -TamperRules
  $script:ServedZip = $tampered
  if (Invoke-FerrispectorUpdate -Offer (Offer $tampered) -Headers $headers) { throw 'un paquete alterado no se instala' }
  if ((Get-Events)[-1].error_code -ne 'UPDATE_HASH_MISMATCH') { throw 'fallo esperado por hash del manifiesto' }
  if (@(Get-ChildItem -LiteralPath $releases -Directory).Count -ne 1) { throw 'no debe quedar una release a medias' }
  $script:UpdateRetryAt = [DateTime]::MinValue

  # 4. La versión nueva no supera la comprobación de arranque: se borra y la instalación sigue igual.
  $broken = New-Package 'broken' -CheckExit 1
  $script:ServedZip = $broken
  if (Invoke-FerrispectorUpdate -Offer (Offer $broken) -Headers $headers) { throw 'una versión que no arranca no se instala' }
  if ((Get-Events)[-1].error_code -ne 'UPDATE_CHECK_FAILED') { throw 'fallo esperado en la comprobación' }
  if (@(Get-ChildItem -LiteralPath $releases -Directory).Count -ne 1) { throw 'la release que no arranca se elimina' }
  if ((Get-Content -LiteralPath $ConfigPath -Raw) -ne $originalText -or $script:TaskArguments) { throw 'ni la configuración ni la tarea cambian' }
  $script:UpdateRetryAt = [DateTime]::MinValue

  # 5. Actualización completa.
  $script:ServedZip = $good
  if (-not (Invoke-FerrispectorUpdate -Offer (Offer $good) -Headers $headers)) { throw "la actualización debe aplicarse: $((Get-Events)[-1] | ConvertTo-Json -Compress)" }
  $newRelease = Join-Path $releases ('yara-x-1.25.0-x64-' + (Get-Sha $good).Substring(0, 16))
  foreach ($n in 'manifest.json', 'ferrispector.ps1', 'bin\yr.exe', 'policy\dlp-rules.yarc', 'restore-quarantined-file.ps1', 'rabbitdlp-protect.ps1', 'rabbitdlp-clipboard-guard.ps1') {
    if (-not (Test-Path -LiteralPath (Join-Path $newRelease $n))) { throw "falta $n en la release nueva" }
  }
  $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
  if ($config.rules_path -ne "$newRelease\policy\dlp-rules.yarc" -or $config.fingerprints_path -ne "$newRelease\policy\fingerprints.sha256") { throw 'config.json debe apuntar a la release nueva' }
  if ($config.agent_credential -ne ('x' * 43) -or $config.events_path -ne $script:EventPath) { throw 'se conservan la credencial y el resto de la configuración' }
  if ($script:TaskArguments -notlike "*`"$newRelease\ferrispector.ps1`" -Mode Watch -ConfigPath `"$ConfigPath`"") { throw "acción de la tarea incorrecta: $script:TaskArguments" }
  if (-not $script:RestartForUpdate -or $script:Relaunched -ne 1) { throw 'el agente debe terminar y relanzar la tarea' }
  $types = @(Get-Events | Select-Object -Last 2 | ForEach-Object { $_.event_type })
  if (($types -join ',') -ne 'update_started,update_applied') { throw "eventos esperados: $($types -join ',')" }
  $applied = (Get-Events)[-1]
  if ($applied.from_version -ne '1.2.0' -or $applied.to_version -ne '1.3.0') { throw 'el evento debe indicar las versiones' }
  if (Test-Path -LiteralPath (Join-Path $script:DataRoot 'config.update.json')) { throw 'no debe quedar la configuración candidata' }
  # 6. Ya instalada: aunque la oferta se repita, no se descarga otra vez.
  $before = (Get-Events).Count
  if (Invoke-FerrispectorUpdate -Offer (Offer $good) -Headers $headers) { throw 'no se reinstala mientras se espera el reinicio' }
  if ((Get-Events).Count -ne $before) { throw 'no hay eventos nuevos mientras se espera el reinicio' }

  # 7. Un escaneo en curso se abandona en cuanto queda instalada la versión nueva.
  $folder = Join-Path $tmp 'escaneo'; New-Item -ItemType Directory $folder | Out-Null
  1..5 | ForEach-Object { [IO.File]::WriteAllText("$folder\$_.txt", 'x') }
  $script:RestartForUpdate = $false; $script:ScanCycles = 0; $script:NextScanTrigger = $null; $script:ScopeMode = 'folders'
  $script:WatchRoots = @($folder); $script:Visited = 0; $script:Completed = 0
  function New-FerrispectorScan { @{ truncated = $false } }
  function Get-FerrispectorLimit { return 0 }
  function Test-FerrispectorExcluded { return $false }
  function Add-FerrispectorScanOutcome { }
  function Complete-FerrispectorScan { $script:Completed++ }
  function Invoke-FerrispectorScopedFile { $script:Visited++; if ($script:Visited -eq 2) { $script:RestartForUpdate = $true }; return 'cache_hit' }
  Invoke-FerrispectorReconciliation
  if ($script:Visited -ne 2 -or $script:Completed -ne 0) { throw "el escaneo debía parar en el segundo archivo (vio $script:Visited)" }

  # 8. Programador de tareas real, con una tarea propia sin privilegios: un bloqueo pasajero del
  # archivo se reintenta y solo cambia la acción; si no cede, el error lleva el código de Windows.
  Remove-Item Function:\New-ScheduledTaskAction, Function:\Set-ScheduledTask
  $task = 'rabbitdlp-prueba-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
  $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
  try {
    Register-ScheduledTask -TaskName $task -Action (New-ScheduledTaskAction -Execute $cmd -Argument '/c exit 0') `
      -Trigger (New-ScheduledTaskTrigger -Once -At ([DateTime]::Now.AddDays(20)) -RepetitionInterval (New-TimeSpan -Minutes 5)) `
      -Settings (New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)) -ErrorAction Stop | Out-Null
    $script:Tries = 0
    function Set-ScheduledTask { $script:Tries++; if ($script:Tries -lt 3) { throw 'archivo en uso HRESULT 0x80070020' }; ScheduledTasks\Set-ScheduledTask @args }
    Set-FerrispectorTaskAction -TaskName $task -Execute $cmd -Arguments '/c exit 2' -WaitMilliseconds 10
    $changed = Get-ScheduledTask -TaskName $task
    if ($script:Tries -ne 3 -or $changed.Actions[0].Arguments -ne '/c exit 2' -or $changed.Settings.RestartCount -ne 999 -or $changed.Triggers[0].Repetition.Interval -ne 'PT5M') { throw 'tras el bloqueo debe cambiar solo la acción' }
    $script:Tries = -100
    $message = ''
    try { Set-FerrispectorTaskAction -TaskName $task -Execute $cmd -Arguments '/c exit 3' -Attempts 4 -WaitMilliseconds 10 } catch { $message = [string]$_.Exception.Message }
    if ($message -ne 'UPDATE_TASK_FAILED_80070020' -or $script:Tries -ne -96) { throw "error esperado con código tras 4 intentos: $message" }
  }
  finally { Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue }

  # 9. La comprobación del paquete espera a que el archivo de la tarea quede libre.
  $taskFile = Join-Path $tmp 'tarea'; [IO.File]::WriteAllText($taskFile, 'x')
  if (-not (Wait-FerrispectorTaskFile -Path $taskFile -Seconds 10)) { throw 'un archivo libre no hace esperar' }
  $held = [IO.File]::Open($taskFile, 'Open', 'Read', 'Read')
  try { if (Wait-FerrispectorTaskFile -Path $taskFile -Seconds 2) { throw 'un archivo en uso no está libre' } } finally { $held.Dispose() }
  if (Wait-FerrispectorTaskFile -Path "$taskFile-no-existe" -Seconds 10) { throw 'sin tarea no se espera' }
  Write-Output 'PASS test-ferrispector-update'
}
finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
