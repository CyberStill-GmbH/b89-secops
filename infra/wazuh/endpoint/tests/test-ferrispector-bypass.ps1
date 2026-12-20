<#
  Prueba sin privilegios del permiso temporal (bypass) de ferrispector.ps1: inicio, vencimiento
  con reloj monotónico, retirada, reemplazo y formato desconocido. Carga solo las funciones por
  AST; el control USB real se sustituye por un doble que registra la política aplicada.
  powershell -NoProfile -ExecutionPolicy Bypass -File infra/wazuh/endpoint/tests/test-ferrispector-bypass.ps1
#>
param([string]$Script = (Join-Path (Split-Path -Parent $PSScriptRoot) 'ferrispector/ferrispector.ps1'))
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
foreach ($st in $ast.EndBlock.Statements) { $t = $st.Extent.Text; if ($t -match '^\$script:(FerrispectorLimits|StorageFlags) =') { . ([scriptblock]::Create($t)) } }

# Dobles: reloj controlable y control USB que solo registra lo aplicado.
$script:FakeSeconds = 0.0
$script:BypassClock = [pscustomobject]@{ Elapsed = $null }
function Set-FakeClock([double]$Seconds) { $script:FakeSeconds = $Seconds; $script:BypassClock.Elapsed = [TimeSpan]::FromSeconds($Seconds) }
Set-FakeClock 0
$script:Applied = New-Object System.Collections.Generic.List[object]
function Set-RabbitDlpUsbPolicy { param($Policy, $DataRoot) $script:Applied.Add($Policy); if ($Policy.enabled) { @{ status = 'active'; code = 'LOCAL_POLICY_ACTIVE' } } else { @{ status = 'disabled'; code = 'POLICY_DISABLED' } } }
function Get-RabbitDlpUsbEngine { param($Policy) 'windows-local' }

$tmp = Join-Path $env:TEMP ('fsp-bypass-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $tmp | Out-Null
$script:DataRoot = $tmp; $script:EventPath = Join-Path $tmp 'events.jsonl'
$script:FerrispectorConfig = [pscustomobject]@{}
$script:UsbControlPolicy = @{ enabled = $true; engine = 'windows-local'; access = 'block'; supportedPlanConfirmed = $false; allowedGroups = @() }
$script:LastScanned = @{ 'C:\x' = '1:1' }
$script:PolicyRescanNeeded = $false
$script:Bypass = $null
function Get-Events { @(Get-Content -LiteralPath $script:EventPath -ErrorAction SilentlyContinue | ForEach-Object { $_ | ConvertFrom-Json }) }
$id1 = '11111111-1111-4111-8111-111111111111'
$id2 = '22222222-2222-4222-8222-222222222222'

# 1. Sin permiso: USB bloqueado y cuarentena activa.
if ((Get-FerrispectorEffectiveUsbPolicy).enabled -ne $true) { throw 'sin permiso el USB debe seguir bloqueado' }
if (Test-FerrispectorBypass -Control 'quarantine') { throw 'sin permiso no hay bypass' }

# 2. Permiso de 300 s para USB: la política efectiva queda desactivada y se informa al SIEM.
Update-FerrispectorBypass -Granted ([pscustomobject]@{ id = $id1; controls = @('usb'); remainingSeconds = 300 })
if (-not (Test-FerrispectorBypass -Control 'usb')) { throw 'el permiso USB debe estar activo' }
if (Test-FerrispectorBypass -Control 'quarantine') { throw 'la cuarentena no estaba incluida' }
if ((Get-FerrispectorEffectiveUsbPolicy).enabled -ne $false) { throw 'durante el permiso el USB debe quedar libre' }
if ((Get-FerrispectorUsbPolicyLabel) -ne 'bypass') { throw 'la etiqueta USB debe ser bypass' }
$started = (Get-Events)[-1]
if ($started.event_type -ne 'bypass_started' -or $started.bypass_id -ne $id1 -or $started.bypass_controls -ne 'usb' -or $started.bypass_duration_seconds -ne 300) { throw "evento de inicio incorrecto: $($started | ConvertTo-Json -Compress)" }

# 3. La misma concesión nunca alarga el plazo.
Set-FakeClock 100
Update-FerrispectorBypass -Granted ([pscustomobject]@{ id = $id1; controls = @('usb'); remainingSeconds = 28800 })
if ($script:Bypass.DeadlineSeconds -ne 300) { throw "el plazo no debe alargarse: $($script:Bypass.DeadlineSeconds)" }

# 4. Vence sin red: vuelve el bloqueo USB y se informa el fin.
Set-FakeClock 300
Invoke-FerrispectorBypassExpiry
if ($script:Bypass) { throw 'el permiso debía vencer' }
if ($script:Applied[-1].enabled -ne $true) { throw 'al vencer debe volver a aplicarse la política USB real' }
$ended = (Get-Events)[-1]
if ($ended.event_type -ne 'bypass_ended' -or $ended.bypass_end_reason -ne 'expired') { throw 'evento de fin incorrecto' }

# 5. Cuarentena: al retirarse, se vacía la caché y se pide un reescaneo (fail closed).
Update-FerrispectorBypass -Granted ([pscustomobject]@{ id = $id2; controls = @('quarantine', 'usb'); remainingSeconds = 60 })
if (-not (Test-FerrispectorBypass -Control 'quarantine')) { throw 'el permiso de cuarentena debe estar activo' }
Update-FerrispectorBypass -Granted $null
if ($script:Bypass) { throw 'la retirada debe terminar el permiso' }
if ((Get-Events)[-1].bypass_end_reason -ne 'revoked') { throw 'motivo de fin incorrecto' }
if ($script:LastScanned.Count -ne 0 -or -not $script:PolicyRescanNeeded) { throw 'debe reescanear tras la cuarentena' }

# 6. Formato desconocido: nunca relaja controles.
foreach ($bad in @(
    [pscustomobject]@{ id = 'x'; controls = @('usb'); remainingSeconds = 60 },
    [pscustomobject]@{ id = $id1; controls = @('camera'); remainingSeconds = 60 },
    [pscustomobject]@{ id = $id1; controls = @('usb'); remainingSeconds = 999999 },
    [pscustomobject]@{ id = $id1; controls = @(); remainingSeconds = 60 })) {
  Update-FerrispectorBypass -Granted $bad
  if ($script:Bypass) { throw "un permiso inválido no debe aplicarse: $($bad | ConvertTo-Json -Compress)" }
}

Remove-Item -Recurse -Force $tmp
"PASS: permiso temporal de ferrispector.ps1"
