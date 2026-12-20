<#
  Prueba de contención en zonas de salida de ferrispector.ps1 (docs/33) con el motor YARA-X real.
  Sin -Engine (carpeta con bin\yr.exe y policy\dlp-rules.yarc) se omite.
  powershell -NoProfile -ExecutionPolicy Bypass -File infra/wazuh/endpoint/tests/test-ferrispector-egress.ps1 -Engine C:\ruta\paquete
#>
param([string]$Script = (Join-Path (Split-Path -Parent $PSScriptRoot) 'ferrispector/ferrispector.ps1'), [string]$Engine)
if (-not $Engine -or -not (Test-Path -LiteralPath (Join-Path $Engine 'bin\yr.exe'))) { 'SKIP: sin motor YARA-X (-Engine)'; exit 0 }
$ErrorActionPreference = 'Stop'
function Assert-That([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
foreach ($st in $ast.EndBlock.Statements) {
  $t = $st.Extent.Text
  if ($t -match '^\$script:(FerrispectorLimits|StorageFlags|SkipReasons|CloudOfflineAttributes|EgressControl|RemovableDrives|CloudFolderPattern|FingerprintNames|ConsoleUser|GuardRoot|ProtectedPaths|ProtectedPathsDirty|LastGuardPublishAt|RuleLabels) =') { . ([scriptblock]::Create($t)) }
}
. (Join-Path (Split-Path $Script) 'rabbitdlp-quarantine.ps1')
function Set-RabbitDlpPrivateDirectory { param([string]$Path) New-Item -ItemType Directory -Path $Path -Force | Out-Null }
$tmp = Join-Path $env:TEMP ('fsp-egress-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $tmp | Out-Null
$cloud = Join-Path $env:USERPROFILE ('Dropbox-rabbitdlp-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $cloud | Out-Null
try {
  $script:YaraPath = Join-Path $Engine 'bin\yr.exe'
  $script:RulesPath = Join-Path $Engine 'policy\dlp-rules.yarc'
  $script:EnabledRuleIds = @{ 'B89_CRED_GITHUB_TOKEN' = $true }
  $script:FingerprintSet = @{}
  $script:PolicyHash = 'ab'
  $script:ControlPlaneUrl = ''
  $script:RemotePolicyReady = $true
  $script:DataRoot = $tmp
  $script:EventPath = Join-Path $tmp 'events.jsonl'
  $script:QuarantineExactFingerprints = $false
  $script:Bypass = $null
  $script:FerrispectorConfig = [pscustomobject]@{}
  $script:EgressControl = @{ enabled = $true; zones = @('usb', 'cloud'); action = 'quarantine' }
  $file = Join-Path $cloud 'deploy-notes.txt'
  [IO.File]::WriteAllText($file, "notas`nTOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyzAB`n")
  Assert-That ((Get-FerrispectorEgressZone $file) -eq 'cloud') 'La carpeta tipo Dropbox debe ser zona cloud.'
  Invoke-FerrispectorScan -Path $file
  $event = Get-Content $script:EventPath | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.event_type -eq 'match' } | Select-Object -First 1
  Assert-That ($event.egress_zone -eq 'cloud' -and $event.egress_action -eq 'quarantined') "Zona o acción inesperadas: $($event.egress_zone) / $($event.egress_action)"
  Assert-That ([bool]$event.file_owner -and [bool]$event.quarantine_id) 'Falta el dueño o el id de cuarentena.'
  Assert-That ($event.user_action -eq 'sync_to_cloud' -and [bool]$event.user_name) 'Falta qué hizo la persona o quién fue.'
  Assert-That ($event.user_action_text -like ('*deploy-notes.txt*' + $file + '*')) "La acción no nombra el archivo y su ruta: $($event.user_action_text)"
  Assert-That (-not (Test-Path -LiteralPath $file)) 'El archivo debe salir de la carpeta de la nube.'
  Assert-That (@(Get-ChildItem (Join-Path $tmp 'quarantine\objects') -ErrorAction SilentlyContinue).Count -eq 1) 'Debe quedar un objeto en cuarentena.'
  'PASS: zonas de salida (nube) retienen en cuarentena con dueño y alerta 101132'
}
finally {
  Remove-Item -LiteralPath $cloud -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
