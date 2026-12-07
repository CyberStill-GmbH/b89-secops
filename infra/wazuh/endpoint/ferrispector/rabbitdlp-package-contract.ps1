# RabbitDLP package manifest contract for Windows (schema b89.rabbitdlp.package-manifest/1).
# Same rules as package_contract.py: canonical os (windows|macos|linux), architecture (x64|arm64)
# and platform "<os>-<architecture>". The installer dot-sources this file and calls
# Assert-RabbitDlpPackageManifest before it changes the endpoint.

$script:RabbitDlpManifestSchema = 'b89.rabbitdlp.package-manifest/1'
$script:RabbitDlpEngineVersion = '1.24.0'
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
  if ($Manifest.product -ne 'RabbitDLP' -or $Manifest.engine -ne 'YARA-X CLI' -or
      $Manifest.engineVersion -ne $script:RabbitDlpEngineVersion) {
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
}
