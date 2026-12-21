<#
  Prueba sin privilegios de la evidencia enmascarada de ferrispector.ps1 (docs/33).
  powershell -NoProfile -ExecutionPolicy Bypass -File infra/wazuh/endpoint/tests/test-ferrispector-evidence.ps1
#>
param([string]$Script = (Join-Path (Split-Path -Parent $PSScriptRoot) 'ferrispector/ferrispector.ps1'))
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
  if ($f.Name -in @('Get-FerrispectorMasked', 'Protect-FerrispectorContext', 'Get-FerrispectorEvidence', 'Add-FerrispectorFileFacts',
    'Get-FerrispectorSecretKey', 'ConvertTo-FerrispectorSecretText', 'Get-FerrispectorSecretFingerprint', 'Get-FerrispectorSecretEvidence')) { . ([scriptblock]::Create($f.Extent.Text)) }
}
function Assert-That([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
$file = Join-Path $env:TEMP ('fsp-ev-' + [guid]::NewGuid().ToString('N') + '.env')
$secret = 'ghp_1234567890abcdefghijklmnopqrstuvwxyzAB'
$content = "APP=1`nSECRET=abcdefghijklmnopqrstu TOKEN=$secret fin`n"
[IO.File]::WriteAllText($file, $content)
try {
  $evidence = Get-FerrispectorEvidence -Path $file -Strings @([pscustomobject]@{ identifier = '$classic'; offset = $content.IndexOf('ghp_'); match = $secret })
  Assert-That ($evidence.match_line -eq 2) "línea $($evidence.match_line)"
  Assert-That ($evidence.match_pattern -eq 'classic') 'patrón'
  Assert-That (-not $evidence.match_excerpt.Contains($secret)) 'credencial en claro'
  Assert-That (-not $evidence.match_excerpt.Contains('abcdefghijklmnopqrstu')) 'token del contexto en claro'
  Assert-That ($evidence.match_excerpt.Contains('[ghp_' + ([string][char]0x2022) * 12 + 'AB]')) "extracto $($evidence.match_excerpt)"
  $event = @{}; Add-FerrispectorFileFacts $event ([IO.FileInfo]::new($file))
  Assert-That ($event.file_path -eq $file -and $event.file_name -eq [IO.Path]::GetFileName($file)) 'ruta y nombre'
  Assert-That ((Get-FerrispectorMasked '12345') -eq (([string][char]0x2022) * 5)) 'enmascarado corto'
  # Huella del secreto (1.5.1): estable por equipo, distinta por valor, sin el valor en claro.
  $root = Join-Path $env:TEMP ('fsp-key-' + [guid]::NewGuid().ToString('N'))
  try {
    $key = Get-FerrispectorSecretKey $root
    $stored = ([IO.File]::ReadAllText((Join-Path $root 'secret-fingerprint.key'))).Trim()
    Assert-That ($stored -cmatch '^[0-9a-f]{64}$') 'clave persistida'
    $script:SecretKey = $null
    Assert-That ([Convert]::ToBase64String((Get-FerrispectorSecretKey $root)) -eq [Convert]::ToBase64String($key)) 'clave reutilizada'
    $one = Get-FerrispectorSecretEvidence $key @(
      [pscustomobject]@{ identifier = '$a'; offset = 0; match = $secret },
      [pscustomobject]@{ identifier = '$a'; offset = 9; match = "  `"$secret`" " },
      [pscustomobject]@{ identifier = '$a'; offset = 20; match = 'otro-secreto-1234' },
      [pscustomobject]@{ identifier = '$a'; offset = 30; match = '' })
    Assert-That ($one.secret_count -eq 2) "distintos $($one.secret_count)"
    Assert-That ($one.secret_fingerprint -cmatch '^[0-9a-f]{32}$') 'formato'
    Assert-That ($one.secret_fingerprints -eq ($one.secret_fingerprint + ',' + (Get-FerrispectorSecretFingerprint $key 'otro-secreto-1234'))) 'lista'
    Assert-That (-not (($one | ConvertTo-Json -Compress).Contains($secret))) 'secreto en claro'
    Assert-That ((Get-FerrispectorSecretFingerprint ([byte[]]::new(32)) 'TOKEN=ghp_x') -eq '37a1b687279997c6174a5d692680999f') 'paridad con ferrispector.py'
  }
  finally { $script:SecretKey = $null; Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
  Write-Output 'PASS: evidencia enmascarada de ferrispector.ps1'
}
finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
