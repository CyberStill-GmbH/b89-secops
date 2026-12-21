# RabbitDLP package manifest contract for Windows (schema b89.rabbitdlp.package-manifest/1).
# Same rules as package_contract.py: canonical os (windows|macos|linux), architecture (x64|arm64)
# and platform "<os>-<architecture>". The installer dot-sources this file and calls
# Assert-RabbitDlpPackageManifest before it changes the endpoint.

$script:RabbitDlpManifestSchema = 'b89.rabbitdlp.package-manifest/1'
$script:RabbitDlpEngines = @('YARA-X CLI 1.24.0', 'Ferrispector CLI 1.24.0-b89.1')
# Same policy sources and validator rule ids as package_contract.py. The validated file
# imports the dlp module and is present only in Ferrispector CLI packages.
$script:RabbitDlpStarterPolicy = 'starter-credentials.yar'
$script:RabbitDlpValidatedPolicy = 'validated-identifiers.yar'
$script:RabbitDlpValidatedRules = @(
  'B89_CRED_AWS_ACCESS_KEY_ID',
  'B89_PII_PAYMENT_CARD_LUHN',
  'B89_PII_PERU_RUC_VALID'
)
$script:RabbitDlpInstallModes = @(
  'detection, exact-fingerprint quarantine and optional removable-storage control (local Windows policy or Defender); monitored roots are operator supplied',
  'detection, exact-fingerprint quarantine and optional Defender device control; monitored roots are operator supplied'
)

function Assert-RabbitDlpPackageManifest {
  param(
    [Parameter(Mandatory = $true)] $Manifest,
    [Parameter(Mandatory = $true)][ValidateSet('x64', 'arm64')][string] $Architecture
  )
  if ($Manifest.manifestSchema -ne $script:RabbitDlpManifestSchema) {
    throw 'El manifiesto del paquete no usa el esquema admitido por este instalador.'
  }
  if ($Manifest.product -ne 'RabbitDLP' -or
      ('{0} {1}' -f $Manifest.engine, $Manifest.engineVersion) -cnotin $script:RabbitDlpEngines) {
    throw 'El paquete no es un paquete oficial de RabbitDLP con el motor fijado.'
  }
  if ($Manifest.installMode -cnotin $script:RabbitDlpInstallModes) {
    throw 'El modo de instalación del paquete no es reconocido.'
  }
  if ($Manifest.os -cne 'windows' -or $Manifest.architecture -cne $Architecture -or
      $Manifest.platform -cne ('windows-' + $Architecture)) {
    throw 'El paquete no corresponde a esta plataforma y arquitectura.'
  }
  foreach ($field in @('engineBinarySha256', 'rulesSha256', 'fingerprintCatalogSha256')) {
    if ([string]$Manifest.$field -cnotmatch '^[0-9a-f]{64}$') {
      throw "El manifiesto no fija un SHA-256 válido en $field."
    }
  }
  Assert-RabbitDlpCompiledRules -Manifest $Manifest
}

function Assert-RabbitDlpCompiledRules {
  # Additive fields. Packages installed before validator rules omit both and stay valid.
  param([Parameter(Mandatory = $true)] $Manifest)
  $sources = $Manifest.policySources
  $compiled = $Manifest.compiledRuleIds
  $hasSources = $null -ne $sources
  $hasCompiled = $null -ne $compiled
  if (-not $hasSources -and -not $hasCompiled) { return }
  $items = @($sources)
  $ids = @($compiled | ForEach-Object { [string]$_ })
  if (-not $hasSources -or -not $hasCompiled -or $items.Count -lt 1 -or $ids.Count -lt 1 -or [string]::IsNullOrEmpty([string]$items[0])) {
    throw 'El manifiesto declara las reglas compiladas de forma incompleta.'
  }
  $names = New-Object System.Collections.Generic.List[string]
  foreach ($item in $items) {
    $name = [string]$item.name
    $sha = [string]$item.sha256
    if (($name -cne $script:RabbitDlpStarterPolicy -and $name -cne $script:RabbitDlpValidatedPolicy) -or
        $sha -cnotmatch '^[0-9a-f]{64}$') {
      throw 'El manifiesto no describe un origen de reglas admitido.'
    }
    $names.Add($name)
  }
  if ($names[0] -cne $script:RabbitDlpStarterPolicy) {
    throw 'El manifiesto no incluye la política base de RabbitDLP.'
  }
  if (@($names | Select-Object -Unique).Count -ne $names.Count) {
    throw 'El manifiesto repite un origen de reglas.'
  }
  if ([string]$Manifest.policySourceSha256 -cne [string]$items[0].sha256) {
    throw 'La huella de la política base no coincide con policySourceSha256.'
  }
  foreach ($id in $ids) {
    if ($id -cnotmatch '^B89_[A-Z0-9_]+$') {
      throw 'El manifiesto incluye un identificador de regla no admitido.'
    }
  }
  # Ordinal order, the same order Python sorted() writes into the manifest.
  $sorted = [string[]]@($ids)
  [Array]::Sort($sorted, [StringComparer]::Ordinal)
  for ($i = 0; $i -lt $ids.Count; $i++) {
    if ($ids[$i] -cne $sorted[$i]) {
      throw 'El manifiesto no ordena los identificadores de reglas compiladas.'
    }
  }
  $hasValidated = $names -ccontains $script:RabbitDlpValidatedPolicy
  $fork = $Manifest.engine -ceq 'Ferrispector CLI'
  if ($fork -and -not $hasValidated) {
    throw 'El paquete del motor Ferrispector no incluye las reglas validadas.'
  }
  if (-not $fork -and $hasValidated) {
    throw 'El paquete del motor YARA-X no puede incluir reglas que importan el módulo dlp.'
  }
  foreach ($rule in $script:RabbitDlpValidatedRules) {
    $present = $ids -ccontains $rule
    if ($hasValidated -and -not $present) {
      throw 'El paquete Ferrispector no compiló una regla validada.'
    }
    if (-not $hasValidated -and $present) {
      throw 'El paquete YARA-X declara una regla que solo compila el motor Ferrispector.'
    }
  }
}
