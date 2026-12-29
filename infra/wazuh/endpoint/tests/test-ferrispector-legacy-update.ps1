<#
  Los agentes 1.4.x a 1.5.2 se actualizan copiando solo bin\, policy\ y una lista fija de archivos.
  Con un paquete real, prepara la carpeta como lo hacen ellos y exige que -Mode Check funcione:
  si falla aquí, esos equipos se quedan para siempre en su versión (pasó con 1.5.0 a 1.5.2).
  powershell -NoProfile -ExecutionPolicy Bypass -File test-ferrispector-legacy-update.ps1 -PackageDirectory <paquete extraído>
#>
param([Parameter(Mandatory = $true)][string] $PackageDirectory)
$ErrorActionPreference = 'Stop'
# Copia literal de $script:UpdateRequiredFiles en 1.4.4-1.5.2, más el desinstalador. No añadir nada.
$legacyFiles = @('ferrispector.ps1', 'rabbitdlp-device-control.ps1', 'rabbitdlp-quarantine.ps1',
  'restore-quarantined-file.ps1', 'THIRD-PARTY-NOTICES.txt', 'manifest.json', 'remove-windows-endpoint.ps1')
$tmp = Join-Path $env:TEMP ('fsp-legacy-' + [guid]::NewGuid().ToString('N'))
try {
  $release = Join-Path $tmp 'releases\new'
  $data = Join-Path $tmp 'data'
  $watch = Join-Path $tmp 'watch'
  New-Item -ItemType Directory -Path $release, $data, $watch -Force | Out-Null
  foreach ($folder in 'bin', 'policy') { Copy-Item -LiteralPath (Join-Path $PackageDirectory $folder) -Destination $release -Recurse }
  foreach ($name in $legacyFiles) { Copy-Item -LiteralPath (Join-Path $PackageDirectory $name) -Destination $release }
  $configPath = Join-Path $data 'config.json'
  [ordered]@{
    schema_version = 2; watch_roots = @($watch); include_subdirectories = $true
    rules_path = Join-Path $release 'policy\dlp-rules.yarc'
    fingerprints_path = Join-Path $release 'policy\fingerprints.sha256'
    events_path = Join-Path $data 'events.jsonl'
  } | ConvertTo-Json | Set-Content -LiteralPath $configPath -Encoding utf8
  $powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  # Igual que el actualizador: cualquier texto en la salida de error también cuenta como fallo.
  $output = @(& $powerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $release 'ferrispector.ps1') -Mode Check -ConfigPath $configPath 2>&1 | ForEach-Object { [string]$_ })
  if ($LASTEXITCODE -ne 0 -or -not ($output -match '^RABBITDLP_CHECK_OK')) { throw "la comprobación falló: $($output -join ' ')" }
  foreach ($name in 'rabbitdlp-protect.ps1', 'rabbitdlp-clipboard-guard.ps1') {
    if ((Get-FileHash (Join-Path $release $name)).Hash -ne (Get-FileHash (Join-Path $PackageDirectory $name)).Hash) { throw "$name no se repuso" }
  }
  Write-Output 'PASS test-ferrispector-legacy-update'
}
finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
