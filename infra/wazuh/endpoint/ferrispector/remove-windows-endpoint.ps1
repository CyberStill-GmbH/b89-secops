[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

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

foreach ($taskName in @('RabbitDLP', 'B89 Ferrispector')) {
  $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  if (-not $task) { continue }
  Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
}

$wazuhChanged = Remove-WazuhRabbitDlpLocalfile
if ($wazuhChanged) {
  $wazuh = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
  if ($wazuh -and $wazuh.Status -eq 'Running') { Restart-Service -Name 'WazuhSvc' -Force }
}

$programRoots = @(
  (Join-Path $env:ProgramFiles 'B89\Ferrispector')
)
foreach ($path in $programRoots) {
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
}

$dataRoot = Join-Path $env:ProgramData 'B89\Ferrispector'
if (Test-Path -LiteralPath $dataRoot) { Remove-Item -LiteralPath $dataRoot -Recurse -Force }

$diagnosticRoot = Join-Path $env:ProgramData 'B89\RabbitDLP\Logs'
if (Test-Path -LiteralPath $diagnosticRoot) { Remove-Item -LiteralPath $diagnosticRoot -Recurse -Force }
$rabbitDlpProgramDataRoot = Join-Path $env:ProgramData 'B89\RabbitDLP'
if ((Test-Path -LiteralPath $rabbitDlpProgramDataRoot) -and
    -not (Get-ChildItem -LiteralPath $rabbitDlpProgramDataRoot -Force | Select-Object -First 1)) {
  Remove-Item -LiteralPath $rabbitDlpProgramDataRoot -Force
}

Write-Output 'RabbitDLP was removed. The Wazuh agent and approved folders were kept.'
Write-Output 'Revoke the endpoint credential from DLP de endpoints if this computer must be disconnected remotely.'
