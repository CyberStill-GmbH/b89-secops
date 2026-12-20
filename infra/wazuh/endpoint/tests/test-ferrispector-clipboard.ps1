<#
  Prueba del bloqueo de copiar y pegar (docs/33) del lado del agente: estado publicado para el
  vigilante (sin rutas en claro) y avisos de la bandeja convertidos en eventos 101132 con qué hizo
  la persona, el archivo y su ruta. No necesita el motor YARA-X.
  powershell -NoProfile -ExecutionPolicy Bypass -File infra/wazuh/endpoint/tests/test-ferrispector-clipboard.ps1
#>
param([string]$Script = (Join-Path (Split-Path -Parent $PSScriptRoot) 'ferrispector/ferrispector.ps1'))
$ErrorActionPreference = 'Stop'
function Assert-That([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
foreach ($st in $ast.EndBlock.Statements) {
  $t = $st.Extent.Text
  if ($t -match '^\$script:(FerrispectorLimits|StorageFlags|EgressControl|FingerprintNames|ConsoleUser|GuardRoot|GuardStateHash|GuardPrepared|ProtectedPaths|ProtectedPathsDirty|LastGuardPublishAt|RuleLabels) =') { . ([scriptblock]::Create($t)) }
}
$tmp = Join-Path $env:TEMP ('fsp-clip-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $tmp | Out-Null
try {
  # Sin icacls: el directorio de prueba debe poder borrarse.
  function Initialize-FerrispectorGuardRoot { New-Item -ItemType Directory -Path (Join-Path $script:GuardRoot 'spool') -Force | Out-Null }
  $script:GuardRoot = Join-Path $tmp 'Guard'
  $script:DataRoot = $tmp
  $script:EventPath = Join-Path $tmp 'events.jsonl'
  $script:FerrispectorConfig = [pscustomobject]@{}
  $script:Bypass = $null
  $script:PolicyHash = 'ab'
  $script:EnabledRuleIds = @{ 'B89_CRED_GITHUB_TOKEN' = $true; 'B89_CRED_AWS_ACCESS_KEY_PAIR' = $true }
  $document = Join-Path $tmp 'contrato-clientes.docx'
  [IO.File]::WriteAllBytes($document, [byte[]](1, 2, 3, 4))
  $documentHash = Get-FerrispectorSha256 -Path $document
  $script:FingerprintSet = @{ $documentHash = $true }
  $script:FingerprintNames = @{ $documentHash = 'Contrato marco de clientes 2026' }
  $script:EgressControl = @{ enabled = $true; zones = @('usb', 'clipboard'); action = 'quarantine' }
  $secret = Join-Path $tmp 'claves.env'
  [IO.File]::WriteAllText($secret, "GITHUB=ghp_1234567890abcdefghijklmnopqrstuvwxyzAB`n")
  Set-FerrispectorProtectedPath $secret 'B89_CRED_GITHUB_TOKEN'

  Publish-FerrispectorClipboardGuard
  $stateText = [IO.File]::ReadAllText((Join-Path $script:GuardRoot 'state.json'))
  $state = $stateText | ConvertFrom-Json
  Assert-That ($state.enabled -and $state.action -eq 'block') 'El vigilante debe quedar activo y en modo bloqueo.'
  Assert-That (@($state.fingerprintsSha256) -contains $documentHash) 'Falta la huella del documento protegido.'
  Assert-That (@($state.protectedPathsSha256).Count -eq 1) 'Falta la huella de la ruta con hallazgo.'
  Assert-That (-not ($stateText -match 'claves|contrato|Contrato')) 'El estado público no debe llevar rutas ni nombres en claro.'

  $spool = Join-Path $script:GuardRoot 'spool'
  @{ kind = 'text'; rule_id = 'B89_CRED_AWS_ACCESS_KEY_PAIR'; match_excerpt = '[AKIA' + [char]0x2022 + [char]0x2022 + 'XY]'; process_name = 'notepad.exe'; action = 'blocked'; user_name = 'X\falso' } |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $spool 'a.json') -Encoding utf8
  @{ kind = 'file'; rule_id = ''; file_path = $secret; process_name = 'explorer.exe'; action = 'blocked' } |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $spool 'b.json') -Encoding utf8
  @{ kind = 'file'; rule_id = 'B89_DLP_EXACT_FILE_FINGERPRINT'; file_path = $document; process_name = 'explorer.exe'; action = 'blocked' } |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $spool 'c.json') -Encoding utf8
  # Regla apagada en la política: se descarta.
  @{ kind = 'text'; rule_id = 'B89_PII_EIGHT_DIGITS'; action = 'blocked' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $spool 'd.json') -Encoding utf8

  Invoke-FerrispectorClipboardSpool
  Assert-That (@(Get-ChildItem $spool -File).Count -eq 0) 'La bandeja debe quedar vacía.'
  $events = @(Get-Content $script:EventPath -Encoding utf8 | ForEach-Object { $_ | ConvertFrom-Json })
  Assert-That ($events.Count -eq 3) "Se esperaban 3 eventos, hubo $($events.Count)."
  $text = $events | Where-Object { $_.user_action -eq 'clipboard_copy_text' }
  Assert-That ($text.egress_zone -eq 'clipboard' -and $text.egress_action -eq 'blocked') 'El texto copiado debe quedar como bloqueado en la zona clipboard.'
  Assert-That ($text.user_action_text -like '*claves de acceso de AWS*notepad.exe*') "Acción sin detalle: $($text.user_action_text)"
  Assert-That ($text.user_name -and $text.user_name -ne 'X\falso') 'El autor sale del dueño del aviso, no de lo que dice el aviso.'
  $file = $events | Where-Object { $_.file_name -eq 'claves.env' }
  Assert-That ($file.yara_rule_id -eq 'B89_CRED_GITHUB_TOKEN') 'El agente resuelve la regla por la huella de la ruta.'
  Assert-That ($file.user_action_text -like ('*claves.env*' + $secret + '*token de GitHub*explorer.exe')) "Acción sin archivo y ruta: $($file.user_action_text)"
  $copy = $events | Where-Object { $_.yara_rule_id -eq 'B89_DLP_EXACT_FILE_FINGERPRINT' }
  Assert-That ($copy.fingerprint_name -eq 'Contrato marco de clientes 2026' -and $copy.user_action_text -like '*Contrato marco de clientes 2026*') 'Falta el nombre del documento protegido.'

  $script:EgressControl = @{ enabled = $true; zones = @('usb'); action = 'quarantine' }
  Publish-FerrispectorClipboardGuard
  $state = [IO.File]::ReadAllText((Join-Path $script:GuardRoot 'state.json')) | ConvertFrom-Json
  Assert-That (-not $state.enabled -and @($state.fingerprintsSha256).Count -eq 0) 'Sin la zona clipboard el vigilante se apaga y no recibe huellas.'
  'PASS: bloqueo de copiar y pegar (estado sin rutas, avisos con usuario, archivo y ruta)'
}
finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
