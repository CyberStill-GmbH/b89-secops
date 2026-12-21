# Instalación silenciosa de RabbitDLP para Intune y GPO.
# La clave de inscripción se lee de un archivo o del entorno. No se escribe en
# el registro de instalación ni se pasa como argumento de proceso.
[CmdletBinding()]
param(
  [string] $PackagePath,
  [string] $ExpectedPackageSha256,
  [string[]] $WatchRoot,
  [string] $ControlPlaneUrl,
  [string] $WazuhManager,
  [string] $TokenFile,
  [switch] $DryRun
)

$ErrorActionPreference = 'Stop'

function Get-RabbitDlpEnrollmentToken {
  $candidates = @()
  if ($TokenFile) { $candidates += $TokenFile }
  if ($env:RABBITDLP_ENROLLMENT_TOKEN_FILE) { $candidates += $env:RABBITDLP_ENROLLMENT_TOKEN_FILE }
  $programData = [Environment]::GetFolderPath('CommonApplicationData')
  $candidates += (Join-Path $programData 'B89\RabbitDLP\mdm\enrollment-token')
  foreach ($path in $candidates) {
    if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) {
      $value = [IO.File]::ReadAllText($path).Trim()
      if (-not $value) { throw 'enrollment token file is empty' }
      return @{ Value = $value; Source = 'file'; Path = $path }
    }
  }
  if ($env:RABBITDLP_ENROLLMENT_TOKEN) {
    return @{ Value = $env:RABBITDLP_ENROLLMENT_TOKEN.Trim(); Source = 'environment'; Path = $null }
  }
  throw 'no enrollment token: supply a token file from the MDM secret store or set RABBITDLP_ENROLLMENT_TOKEN_FILE / RABBITDLP_ENROLLMENT_TOKEN'
}

function Write-RabbitDlpSilentLog([string] $Message) {
  # El registro nunca incluye la clave.
  Write-Output $Message
}

$resolved = Get-RabbitDlpEnrollmentToken
$token = $resolved.Value
$source = $resolved.Source
try {
  if (-not $ControlPlaneUrl) { $ControlPlaneUrl = $env:RABBITDLP_CONTROL_PLANE_URL }
  if (-not $ControlPlaneUrl) { throw 'control plane URL is required' }
  $uri = [Uri]$ControlPlaneUrl
  if ($uri.Scheme -ne 'https' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment) {
    throw 'control plane URL must be HTTPS without user, query, or fragment'
  }
  if (-not $WatchRoot -or $WatchRoot.Count -eq 0) {
    if ($env:RABBITDLP_WATCH_ROOT) { $WatchRoot = @($env:RABBITDLP_WATCH_ROOT) }
  }
  if (-not $WatchRoot -or $WatchRoot.Count -eq 0) { throw 'at least one WatchRoot is required' }
  if (-not $PackagePath) { $PackagePath = $env:RABBITDLP_PACKAGE }
  if (-not $WazuhManager) { $WazuhManager = $env:RABBITDLP_WAZUH_MANAGER }

  if ($DryRun) {
    Write-RabbitDlpSilentLog "token_source=$source"
    Write-RabbitDlpSilentLog 'token_present=true'
    Write-RabbitDlpSilentLog ("control_plane_url=" + $uri.AbsoluteUri.TrimEnd('/'))
    Write-RabbitDlpSilentLog ("watch_roots=" + ($WatchRoot -join ','))
    Write-RabbitDlpSilentLog ("package=" + $PackagePath)
    Write-RabbitDlpSilentLog ("wazuh_manager=" + $WazuhManager)
    return
  }

  if (-not $PackagePath -or -not (Test-Path -LiteralPath $PackagePath -PathType Leaf)) {
    throw 'RabbitDLP package ZIP is missing'
  }
  if (-not $ExpectedPackageSha256) {
    $ExpectedPackageSha256 = (Get-FileHash -LiteralPath $PackagePath -Algorithm SHA256).Hash.ToLowerInvariant()
  }
  if (-not $WazuhManager) { throw 'WazuhManager is required for a real Windows install' }

  $installer = Join-Path $PSScriptRoot '..\install-windows-endpoint.ps1'
  if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
    $installer = Join-Path $PSScriptRoot 'install-windows-endpoint.ps1'
  }
  if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
    throw 'install-windows-endpoint.ps1 is missing'
  }

  # El instalador existente lee la clave desde SetupConfigPath y borra el JSON.
  $setupPath = Join-Path ([IO.Path]::GetTempPath()) ('rabbitdlp-setup-' + [guid]::NewGuid().ToString('N') + '.json')
  $setup = @{
    packagePath = [IO.Path]::GetFullPath($PackagePath)
    packageSha256 = $ExpectedPackageSha256.ToLowerInvariant()
    wazuhManager = $WazuhManager
    wazuhAgentGroup = 'default'
    wazuhAgentName = $env:COMPUTERNAME
    watchRoots = @($WatchRoot)
    dlpControlPlaneUrl = $uri.AbsoluteUri.TrimEnd('/')
    dlpEnrollmentToken = $token
  }
  $json = $setup | ConvertTo-Json -Compress
  [IO.File]::WriteAllText($setupPath, $json, [Text.UTF8Encoding]::new($false))
  $setup = $null
  $json = $null
  $token = $null
  $env:RABBITDLP_ENROLLMENT_TOKEN = $null
  try {
    & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $installer -SetupConfigPath $setupPath
    if ($LASTEXITCODE) { throw "silent install failed with exit $LASTEXITCODE" }
  }
  finally {
    if (Test-Path -LiteralPath $setupPath) { Remove-Item -LiteralPath $setupPath -Force -ErrorAction SilentlyContinue }
  }
}
finally {
  $token = $null
  $resolved = $null
}
