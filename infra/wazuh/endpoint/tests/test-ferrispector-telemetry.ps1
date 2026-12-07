<#
  Prueba sin privilegios de la telemetría de ferrispector.ps1 (resumen, rotación, guarda de
  cuarentena, salud del almacenamiento). Carga solo las funciones por AST; no ejecuta el agente.
  powershell -NoProfile -ExecutionPolicy Bypass -File infra/wazuh/endpoint/tests/test-ferrispector-telemetry.ps1
#>
param([string]$Script = (Join-Path (Split-Path -Parent $PSScriptRoot) 'ferrispector/ferrispector.ps1'))
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
# top-level limits/flags assignments
foreach ($st in $ast.EndBlock.Statements) { $t = $st.Extent.Text; if ($t -match '^\$script:(FerrispectorLimits|StorageFlags|SkipReasons) =') { . ([scriptblock]::Create($t)) } }
$tmp = Join-Path $env:TEMP ('fsp-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $tmp | Out-Null
$script:DataRoot = $tmp; $script:EventPath = Join-Path $tmp 'events.jsonl'
$script:FerrispectorConfig = [pscustomobject]@{ events_max_bytes = 1 }
$script:WatchRoots = @('C:\no-existe-b89', $tmp); $script:PolicyRevision = 4; $script:PolicyHash = 'ab'
$script:LastSummaryStatus = ''; $script:LastSummaryEmittedAt = [DateTime]::MinValue
[IO.File]::WriteAllText($script:EventPath, ('x' * 1100KB))
$scan = New-FerrispectorScan -Trigger 'startup'
$scan.roots_inaccessible = 1
Add-FerrispectorScanOutcome $scan 'examined'; Add-FerrispectorScanOutcome $scan 'cache_hit'; Add-FerrispectorScanOutcome $scan 'vanished'
Complete-FerrispectorScan -Scan $scan
if (-not (Test-Path "$($script:EventPath).1")) { throw 'no rotation' }
$lines = @(Get-Content -LiteralPath $script:EventPath)
$event = $lines[-1] | ConvertFrom-Json
if ($event.event_type -ne 'scan_summary' -or $event.coverage_status -ne 'degraded' -or $event.files_skipped -ne 1) { throw "bad summary $($lines[-1])" }
if ([IO.File]::ReadAllBytes($script:EventPath)[0] -eq 0xEF) { throw 'BOM' }
$ack = @{ revision = 4; scanSummary = $script:LastScanSummary } | ConvertTo-Json -Compress -Depth 6
if ($ack -notmatch '"skippedByReason":\{') { throw "ack $ack" }
if ($ack -match 'no-existe') { throw 'path leaked' }
$script:FerrispectorConfig = [pscustomobject]@{ min_free_bytes = 1099511627776 }
$h = Send-FerrispectorStorageHealth
if ($h.storage_code -ne 'LOW_DISK_SPACE') { throw "health $($h.storage_code)" }
if ((Get-FerrispectorQuarantineBlock -Incoming 20MB) -ne 'LOW_DISK_SPACE') { throw 'guard' }
$script:FerrispectorConfig = [pscustomobject]@{ quarantine_max_bytes = 1 }
if ((Get-FerrispectorQuarantineBlock -Incoming 20MB) -ne 'QUARANTINE_LIMIT_REACHED') { throw 'guard2' }
$script:EventPath = $tmp  # directory: writes fail but must not throw
Write-FerrispectorEvent @{ event_type = 'x' }
if ($script:StorageFlags.EventWriteFailures -ne 1) { throw 'write failure not counted' }
Remove-Item -Recurse -Force $tmp
"PASS: telemetría de ferrispector.ps1"
