<#
  Prueba sin privilegios del alcance de inspección de ferrispector.ps1 (docs/33): volúmenes fijos,
  exclusiones explícitas, uniones que no se siguen, límite de tamaño, tope de archivos por ciclo y
  el resumen de cobertura que recibe la consola. Carga solo funciones por AST; no ejecuta el agente.
  powershell -NoProfile -ExecutionPolicy Bypass -File infra/wazuh/endpoint/tests/test-ferrispector-scope.ps1
#>
param([string]$Script = (Join-Path (Split-Path -Parent $PSScriptRoot) 'ferrispector/ferrispector.ps1'))
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
foreach ($st in $ast.EndBlock.Statements) {
  $t = $st.Extent.Text
  if ($t -match '^\$script:(FerrispectorLimits|StorageFlags|SkipReasons|CloudOfflineAttributes) =' -or
      ($t -match '^Add-Type' -and $t -match 'B89ReparseTag')) { . ([scriptblock]::Create($t)) }
}
function Assert-That([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }

# Stubs: the real scan needs YARA-X; the policy sync needs the control plane.
function Invoke-FerrispectorScan { param([string]$Path) $script:Scanned.Add($Path); $script:LastScanOutcome = 'examined' }
function Sync-FerrispectorPolicy { }
$script:Scanned = [Collections.Generic.List[string]]::new()
$script:ControlPlaneUrl = ''
$script:LastPolicyAttemptAt = [DateTime]::UtcNow
$script:PolicyPollSeconds = 5
$script:LastScanned = @{}
$script:ScanCycles = 0
$script:LastSummaryStatus = ''; $script:LastSummaryEmittedAt = [DateTime]::MinValue
$script:PolicyRevision = 3; $script:PolicyHash = 'ab'

$tmp = Join-Path $env:TEMP ('fsp-scope-' + [guid]::NewGuid().ToString('N'))
$root = Join-Path $tmp 'aprobada'
$outside = Join-Path $tmp 'fuera'
New-Item -ItemType Directory -Path $root, $outside, (Join-Path $root 'privado'), (Join-Path $root 'node_modules') -Force | Out-Null
try {
  $script:DataRoot = Join-Path $tmp 'data'
  New-Item -ItemType Directory -Path $script:DataRoot | Out-Null
  $script:EventPath = Join-Path $script:DataRoot 'events.jsonl'

  # 1. Exclusiones integradas (volúmenes fijos): sistema, programas, perfiles técnicos y cachés.
  $script:ScopeMode = 'fixed-volumes'
  $script:FerrispectorConfig = [pscustomobject]@{ exclude_paths = @('D:\Compartida\Backups') }
  $script:ExclusionPattern = New-FerrispectorExclusionPattern
  foreach ($path in @("$env:SystemRoot\System32\drivers\etc\hosts", "$env:ProgramFiles\App\x.dll", "$env:ProgramData\B89\x",
      'C:\$Recycle.Bin\S-1-5\x', 'C:\pagefile.sys', 'C:\Users\ana\AppData\Local\x', 'C:\Users\ana\NTUSER.DAT',
      'C:\Users\Default\x', 'C:\System Volume Information\x', 'D:\Compartida\Backups\a.zip', 'C:\Users\ana\src\app\node_modules\x.js')) {
    Assert-That (Test-FerrispectorExcluded -Path $path) "no excluida: $path"
  }
  foreach ($path in @('C:\Users\ana\Documents\clientes.xlsx', 'C:\Users\ana\Desktop\a.txt', 'D:\Proyectos\informe.docx',
      'C:\Users\ana\OneDrive - B89\contrato.pdf', 'D:\Compartida\Backups-2024\a.zip')) {
    Assert-That (-not (Test-FerrispectorExcluded -Path $path)) "excluida por error: $path"
  }
  Assert-That ($script:ExclusionCount -ge 7) "conteo de exclusiones $($script:ExclusionCount)"
  $volumes = @(Get-FerrispectorFixedVolumes)
  Assert-That ($volumes.Count -ge 1 -and ($volumes -contains ($env:SystemDrive.ToUpperInvariant() + '\'))) "volúmenes: $($volumes -join ',')"
  $script:FerrispectorConfig = [pscustomobject]@{ approved_volumes = @('Z:') }
  Assert-That (@(Get-FerrispectorFixedVolumes).Count -eq 0) 'approved_volumes no restringe'

  # 2. Recorrido con límites: tamaño, unión no seguida, exclusión explícita, tope por ciclo.
  $script:ScopeMode = 'folders'
  $script:FerrispectorConfig = [pscustomobject]@{
    watch_roots = @($root); exclude_paths = @((Join-Path $root 'privado')); max_file_bytes = 1048576; max_files_per_cycle = 100
  }
  $script:ExclusionPattern = New-FerrispectorExclusionPattern
  $script:WatchRoots = @(Get-FerrispectorScopeRoots)
  1..3 | ForEach-Object { [IO.File]::WriteAllText((Join-Path $root "doc-$_.txt"), 'hola') }
  [IO.File]::WriteAllText((Join-Path $root 'privado\nomina.txt'), 'no tocar')
  [IO.File]::WriteAllText((Join-Path $outside 'externo.txt'), 'no seguir')
  $big = [IO.File]::Create((Join-Path $root 'grande.bin')); $big.SetLength(2MB); $big.Dispose()
  cmd.exe /c mklink /J "$root\enlace" "$outside" | Out-Null
  Assert-That (Test-Path -LiteralPath "$root\enlace\externo.txt") 'no se creó la unión de prueba'

  Invoke-FerrispectorReconciliation
  $summary = $script:LastScanSummary
  Assert-That ($script:Scanned.Count -eq 3) "examinados: $($script:Scanned -join ', ')"
  Assert-That (-not ($script:Scanned | Where-Object { $_ -match 'externo|nomina|grande' })) "fuera de alcance: $($script:Scanned -join ', ')"
  Assert-That ($summary.skippedByReason.tooLarge -eq 1) "tooLarge=$($summary.skippedByReason.tooLarge)"
  Assert-That ($summary.skippedByReason.reparsePoint -eq 1) "reparsePoint=$($summary.skippedByReason.reparsePoint)"
  Assert-That ($summary.scope.mode -eq 'folders' -and $summary.scope.directoriesExcluded -eq 1 -and -not $summary.scope.truncated) "scope=$($summary.scope | ConvertTo-Json -Compress)"
  # node_modules solo se excluye en volúmenes fijos: aquí se recorre (vacía).

  # 3. Segunda pasada: todo en caché.
  $script:Scanned.Clear()
  Invoke-FerrispectorReconciliation
  Assert-That ($script:Scanned.Count -eq 0 -and $script:LastScanSummary.cacheHits -eq 3) 'la caché no evitó reescanear'

  # 4. Tope por ciclo: se detiene, lo marca y la cobertura queda degradada (cycle_limit).
  1..150 | ForEach-Object { [IO.File]::WriteAllText((Join-Path $root "masivo-$_.txt"), "$_") }
  $script:Scanned.Clear()
  Invoke-FerrispectorReconciliation
  Assert-That ($script:Scanned.Count -eq 100 -and $script:LastScanSummary.scope.truncated) "tope: $($script:Scanned.Count)"
  $last = (Get-Content -LiteralPath $script:EventPath | Select-Object -Last 1) | ConvertFrom-Json
  Assert-That ($last.coverage_status -eq 'degraded' -and $last.coverage_reason -eq 'cycle_limit') "evento: $($last | ConvertTo-Json -Compress)"
  $script:Scanned.Clear()
  Invoke-FerrispectorReconciliation
  Assert-That ($script:Scanned.Count -eq 50 -and -not $script:LastScanSummary.scope.truncated) "continuación: $($script:Scanned.Count)"

  # 5. El acuse no lleva rutas ni nombres.
  $ack = @{ scanSummary = $script:LastScanSummary } | ConvertTo-Json -Compress -Depth 6
  Assert-That ($ack -notmatch 'aprobada|privado|masivo|fsp-scope') "ruta en el acuse: $ack"
  Write-Output 'PASS: alcance de ferrispector.ps1'
}
finally {
  if (Test-Path -LiteralPath "$root\enlace") { cmd.exe /c rmdir "$root\enlace" | Out-Null }
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
