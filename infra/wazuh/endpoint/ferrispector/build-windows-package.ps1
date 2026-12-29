[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('x64', 'arm64')]
  [string] $Architecture,

  [string] $RulesPath,

  [ValidatePattern('^\d+\.\d+\.\d+$')]
  [string] $PolicyVersion = '1.0.0',

  [ValidatePattern('^\d+\.\d+\.\d+$')]
  [string] $ProductVersion = '1.5.4',

  # rabbitdlp-protect.exe ya compilado para $Architecture (carpeta protect). Opcional.
  [string] $ProtectBinaryPath,

  [Parameter(Mandatory = $true)]
  [string] $OutputPath
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Version = '1.25.0'
$Assets = @{
  x64 = @{
    Name = "yara-x-v$Version-x86_64-pc-windows-msvc.zip"
    Sha256 = '9798c3bcb81652df005f00b9b72e92732c998e925a2973dbd2558ad6f5ccc0ea'
  }
  arm64 = @{
    Name = "yara-x-v$Version-aarch64-pc-windows-msvc.zip"
    Sha256 = '63f477a6e462ef96a32950adf1beb6ca428eb261e458318ac067fc61191e997c'
  }
}

$asset = $Assets[$Architecture]
$releaseUrl = "https://github.com/VirusTotal/yara-x/releases/download/v$Version/$($asset.Name)"
$nativeArchitecture = (Get-CimInstance -ClassName Win32_Processor | Select-Object -First 1 -ExpandProperty Architecture)
$compilerArchitecture = switch ($nativeArchitecture) {
  9 { 'x64' }
  12 { 'arm64' }
  default { throw "Unsupported Windows build-host architecture code '$nativeArchitecture'; a native x64 or ARM64 Windows host is required." }
}
$compilerAsset = $Assets[$compilerArchitecture]
$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ("b89-ferrispector-" + [guid]::NewGuid().ToString('N'))
$archivePath = Join-Path $temporaryRoot $asset.Name
$compilerArchivePath = Join-Path $temporaryRoot ('compiler-' + $compilerAsset.Name)
$extractPath = Join-Path $temporaryRoot 'extract'
$compilerExtractPath = Join-Path $temporaryRoot 'compiler-extract'
$stagePath = Join-Path $temporaryRoot 'package'
$outputFullPath = [IO.Path]::GetFullPath($OutputPath)

if (-not $RulesPath) { $RulesPath = Join-Path $PSScriptRoot 'policy\starter-credentials.yar' }
if (-not (Test-Path -LiteralPath $RulesPath -PathType Leaf)) { throw 'RulesPath must identify an existing .yar or .yara policy file.' }

  if ([IO.Path]::GetExtension($RulesPath) -notin @('.yar', '.yara')) { throw 'RulesPath must be one approved .yar or .yara policy file.' }
if ((Get-Item -LiteralPath $RulesPath).Length -eq 0) { throw 'RulesPath is empty; a policy file is required.' }
if ([IO.Path]::GetExtension($outputFullPath) -ne '.zip') { throw 'OutputPath must end in .zip.' }

try {
  New-Item -ItemType Directory -Path $temporaryRoot, $extractPath, $compilerExtractPath, $stagePath -Force | Out-Null
  Invoke-WebRequest -Uri $releaseUrl -OutFile $archivePath
  $actualHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actualHash -ne $asset.Sha256) {
    throw "YARA-X archive SHA-256 mismatch: expected $($asset.Sha256), got $actualHash."
  }

  Expand-Archive -LiteralPath $archivePath -DestinationPath $extractPath -Force
  $yr = Get-ChildItem -LiteralPath $extractPath -Filter 'yr.exe' -File -Recurse | Select-Object -First 1
  if (-not $yr) { throw 'The verified YARA-X archive did not contain yr.exe.' }

  $compilerYr = $yr.FullName
  if ($compilerArchitecture -ne $Architecture) {
    $compilerUrl = "https://github.com/VirusTotal/yara-x/releases/download/v$Version/$($compilerAsset.Name)"
    Invoke-WebRequest -Uri $compilerUrl -OutFile $compilerArchivePath
    $compilerArchiveHash = (Get-FileHash -LiteralPath $compilerArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($compilerArchiveHash -ne $compilerAsset.Sha256) {
      throw "Native YARA-X compiler archive SHA-256 mismatch: expected $($compilerAsset.Sha256), got $compilerArchiveHash."
    }
    Expand-Archive -LiteralPath $compilerArchivePath -DestinationPath $compilerExtractPath -Force
    $hostYr = Get-ChildItem -LiteralPath $compilerExtractPath -Filter 'yr.exe' -File -Recurse | Select-Object -First 1
    if (-not $hostYr) { throw 'The verified native YARA-X compiler archive did not contain yr.exe.' }
    $compilerYr = $hostYr.FullName
  }

  $binPath = Join-Path $stagePath 'bin'
  $policyPath = Join-Path $stagePath 'policy'
  New-Item -ItemType Directory -Path $binPath, $policyPath -Force | Out-Null
  Copy-Item -LiteralPath $yr.FullName -Destination (Join-Path $binPath 'yr.exe')
  if ($ProtectBinaryPath) { Copy-Item -LiteralPath $ProtectBinaryPath -Destination (Join-Path $binPath 'rabbitdlp-protect.exe') }
  $sourcePolicyPath = Join-Path $policyPath 'approved-dlp-rules.yar'
  $compiledPolicyPath = Join-Path $policyPath 'dlp-rules.yarc'
  # This builder downloads upstream YARA-X, which cannot compile validated-identifiers.yar.
  Copy-Item -LiteralPath $RulesPath -Destination $sourcePolicyPath
  $fingerprintSourcePath = Join-Path $policyPath 'fingerprints.sha256'
  $fingerprintCatalogPath = Join-Path $PSScriptRoot 'policy\fingerprints.sha256'
  if (-not (Test-Path -LiteralPath $fingerprintCatalogPath -PathType Leaf)) {
    throw 'The approved fingerprint catalog file is missing.'
  }
  foreach ($line in (Get-Content -LiteralPath $fingerprintCatalogPath)) {
    $value = $line.Trim()
    if ($value -and -not $value.StartsWith('#') -and $value -notmatch '^[0-9a-fA-F]{64}$') {
      throw 'Each fingerprint must be one SHA-256 hash (64 hexadecimal characters) per line.'
    }
  }
  Copy-Item -LiteralPath $fingerprintCatalogPath -Destination $fingerprintSourcePath
  $policySourceSha256 = (Get-FileHash -LiteralPath $sourcePolicyPath -Algorithm SHA256).Hash.ToLowerInvariant()
  $fingerprintCatalogSha256 = (Get-FileHash -LiteralPath $fingerprintSourcePath -Algorithm SHA256).Hash.ToLowerInvariant()
  $priorErrorPreference = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  $compilerOutputPath = Join-Path $temporaryRoot 'yara-x-compile.stdout.txt'
  $compilerErrorPath = Join-Path $temporaryRoot 'yara-x-compile.stderr.txt'
  try {
    $compileProcess = Start-Process -FilePath $compilerYr `
      -ArgumentList @('compile', ('"' + $sourcePolicyPath + '"'), '--output', ('"' + $compiledPolicyPath + '"')) `
      -WindowStyle Hidden -Wait -PassThru `
      -RedirectStandardOutput $compilerOutputPath -RedirectStandardError $compilerErrorPath
    $compileExitCode = $compileProcess.ExitCode
    $compileOutput = @()
    if (Test-Path -LiteralPath $compilerOutputPath) { $compileOutput += Get-Content -LiteralPath $compilerOutputPath }
    if (Test-Path -LiteralPath $compilerErrorPath) { $compileOutput += Get-Content -LiteralPath $compilerErrorPath }
  }
  finally { $ErrorActionPreference = $priorErrorPreference }
  if ($compileExitCode -ne 0 -or -not (Test-Path -LiteralPath $compiledPolicyPath -PathType Leaf)) {
    throw "YARA-X rejected the supplied DLP policy: $($compileOutput -join ' ')"
  }
  Remove-Item -LiteralPath $sourcePolicyPath -Force
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'ferrispector.ps1') -Destination $stagePath
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'install-windows-endpoint.ps1') -Destination $stagePath
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'rabbitdlp-device-control.ps1') -Destination $stagePath
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'rabbitdlp-quarantine.ps1') -Destination $stagePath
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'rabbitdlp-clipboard-guard.ps1') -Destination $stagePath
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'rabbitdlp-protect.ps1') -Destination $stagePath
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'restore-quarantined-file.ps1') -Destination $stagePath
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'rabbitdlp-package-contract.ps1') -Destination $stagePath
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'remove-windows-endpoint.ps1') -Destination $stagePath
  $diagnoseScript = Join-Path $PSScriptRoot 'diagnose-windows-endpoint.ps1'
  if (Test-Path -LiteralPath $diagnoseScript -PathType Leaf) { Copy-Item -LiteralPath $diagnoseScript -Destination $stagePath }
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'THIRD-PARTY-NOTICES.txt') -Destination $stagePath

  # Windows PowerShell 5.1 reads a .ps1 without BOM as the ANSI code page: Spanish messages come
  # out garbled and some characters (Ñ, Ó, en/em dashes) decode to typographic quotes that end
  # strings. Ship every script as UTF-8 with BOM, whatever the checkout's encoding.
  foreach ($script in Get-ChildItem -LiteralPath $stagePath -Filter '*.ps1' -File) {
    $bytes = [IO.File]::ReadAllBytes($script.FullName)
    $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    if (-not $hasBom) {
      $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
      [IO.File]::WriteAllText($script.FullName, $text, [Text.UTF8Encoding]::new($true))
    }
    $parseErrors = $null
    [void][Management.Automation.Language.Parser]::ParseFile($script.FullName, [ref]$null, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { throw "$($script.Name) does not parse: $($parseErrors[0].Message)" }
  }

  # Second copy for the self-updater of agents up to 1.5.2 (see ferrispector.ps1).
  foreach ($name in @('rabbitdlp-protect.ps1', 'rabbitdlp-clipboard-guard.ps1')) {
    Copy-Item -LiteralPath (Join-Path $stagePath $name) -Destination $binPath
  }

  $compiledIds = [string[]]@(
    [regex]::Matches([IO.File]::ReadAllText($RulesPath), '(?m)^rule\s+([A-Za-z0-9_]+)') |
      ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
  )
  [Array]::Sort($compiledIds, [StringComparer]::Ordinal)
  $manifest = [ordered]@{
    # Schema b89.rabbitdlp.package-manifest/1 (package_contract.py): same fields as the central builder.
    manifestSchema = 'b89.rabbitdlp.package-manifest/1'
    product = 'RabbitDLP'
    productVersion = $ProductVersion
    platform = "windows-$Architecture"
    os = 'windows'
    architecture = $Architecture
    minimumOs = 'Windows 10 22H2 / Windows Server 2019 o posterior, PowerShell 5.1'
    engine = 'YARA-X CLI'
    engineVersion = $Version
    policyName = [IO.Path]::GetFileNameWithoutExtension($RulesPath)
    policyVersion = $PolicyVersion
    policySourceSha256 = $policySourceSha256
    policySources = @(@{ name = [IO.Path]::GetFileName($RulesPath); sha256 = $policySourceSha256 })
    compiledRuleIds = $compiledIds
    fingerprintCatalogSha256 = $fingerprintCatalogSha256
    sourceUrl = $releaseUrl
    sourceArchiveSha256 = $asset.Sha256
    engineBinarySha256 = (Get-FileHash -LiteralPath (Join-Path $binPath 'yr.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
    rulesSha256 = (Get-FileHash -LiteralPath $compiledPolicyPath -Algorithm SHA256).Hash.ToLowerInvariant()
    licenseNotice = 'THIRD-PARTY-NOTICES.txt'
    installMode = 'detection, exact-fingerprint quarantine and optional removable-storage control (local Windows policy or Defender); monitored roots are operator supplied'
  }
  if ($ProtectBinaryPath) {
    $manifest.protectBinarySha256 = (Get-FileHash -LiteralPath (Join-Path $binPath 'rabbitdlp-protect.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
  }
  $json = $manifest | ConvertTo-Json -Depth 4
  # Windows PowerShell 5.1 writes a one-element array as a bare object. policySources is always an array.
  $sourceJson = '[{"name":"' + [IO.Path]::GetFileName($RulesPath) + '","sha256":"' + $policySourceSha256 + '"}]'
  $json = [regex]::Replace($json, '"policySources"\s*:\s*\{[^{}]*\}', '"policySources": ' + $sourceJson, 1)
  [IO.File]::WriteAllText((Join-Path $stagePath 'manifest.json'), $json.TrimEnd() + "`n", [Text.UTF8Encoding]::new($true))

  $parent = Split-Path -Parent $outputFullPath
  if ($parent) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
  if (Test-Path -LiteralPath $outputFullPath) { throw "Output already exists; choose a new package path: $outputFullPath" }
  Compress-Archive -Path (Join-Path $stagePath '*') -DestinationPath $outputFullPath -CompressionLevel Optimal
  $packageSha256 = (Get-FileHash -LiteralPath $outputFullPath -Algorithm SHA256).Hash.ToLowerInvariant()
  Set-Content -LiteralPath ($outputFullPath + '.sha256') -Value ($packageSha256 + '  ' + [IO.Path]::GetFileName($outputFullPath)) -Encoding ascii
  Write-Output "Created $outputFullPath (YARA-X v$Version, $Architecture, verified SHA-256: $packageSha256)."
}
finally {
  if (Test-Path -LiteralPath $temporaryRoot) { Remove-Item -LiteralPath $temporaryRoot -Recurse -Force }
}
