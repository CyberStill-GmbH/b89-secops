# Anillos stable/beta: el actualizador declara el anillo y acepta un rollback
# explícito a la versión anterior. La selección por porcentaje vive en el catálogo.
$ErrorActionPreference = 'Stop'
$dataRoot = Join-Path $env:ProgramData 'B89\Ferrispector'
$config = Get-Content -Raw -LiteralPath (Join-Path $dataRoot 'config.json') | ConvertFrom-Json
if (-not $config.agent_credential) { return }
$origin = [uri]$config.control_plane_url
if ($origin.Scheme -ne 'https' -or $origin.UserInfo -or $origin.Query -or $origin.Fragment) {
  throw 'Invalid RabbitDLP control plane.'
}
$releaseDir = Split-Path -Parent (Split-Path -Parent $config.rules_path)
$installed = Get-Content -Raw -LiteralPath (Join-Path $releaseDir 'manifest.json') | ConvertFrom-Json
$ring = ([string]$config.update_ring).Trim().ToLowerInvariant()
if ($ring -ne 'beta') { $ring = 'stable' }
$headers = @{
  Authorization = 'Bearer ' + $config.agent_credential
  'X-RabbitDLP-Agent-Version' = $installed.productVersion
  'X-RabbitDLP-Platform' = $installed.platform
  'X-RabbitDLP-Update-Ring' = $ring
}
if ($config.agent_id) { $headers['X-RabbitDLP-Agent-Id'] = [string]$config.agent_id }
$url = $origin.AbsoluteUri.TrimEnd('/') + '/api/dlp/agent/update'
$userAgent = "RabbitDLP-Agent/$($installed.productVersion) (Windows; updater)"
$catalog = Invoke-RestMethod -Uri $url -Headers $headers -UserAgent $userAgent -MaximumRedirection 0 -TimeoutSec 20
$release = $catalog.release
$versionPattern = '^\d{1,4}\.\d{1,4}\.\d{1,4}$'
if (-not $release -or $release.version -notmatch $versionPattern -or $installed.productVersion -notmatch $versionPattern) { return }
$rollback = [bool]$release.rollback -and ([version]$release.version -lt [version]$installed.productVersion)
if (-not $rollback -and [version]$release.version -le [version]$installed.productVersion) { return }
if ($release.sha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid RabbitDLP package digest.' }

$work = Join-Path $dataRoot ('update-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
  $zip = Join-Path $work 'package.zip'
  Invoke-WebRequest -UseBasicParsing -Uri ($url + '/' + $release.sha256) -Headers $headers -UserAgent $userAgent -MaximumRedirection 0 -TimeoutSec 120 -OutFile $zip
  if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $release.sha256) { throw 'RabbitDLP package integrity mismatch.' }
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $package = [IO.Compression.ZipFile]::OpenRead($zip)
  try {
    foreach ($name in @('manifest.json', 'install-windows-endpoint.ps1', 'rabbitdlp-package-contract.ps1')) {
      [IO.Compression.ZipFileExtensions]::ExtractToFile($package.GetEntry($name), (Join-Path $work $name))
    }
  } finally { $package.Dispose() }
  $manifest = Get-Content -LiteralPath (Join-Path $work 'manifest.json') -Raw | ConvertFrom-Json
  if ($manifest.productVersion -ne $release.version -or $manifest.platform -ne $installed.platform) { throw 'Unexpected RabbitDLP release.' }
  $wazuhConfig = Get-Content -Raw -LiteralPath 'C:\Program Files (x86)\ossec-agent\ossec.conf'
  if ($wazuhConfig -notmatch '<address>([A-Za-z0-9.-]+)</address>') { throw 'Cannot determine enrolled Wazuh manager.' }
  $manager = $Matches[1]
  & (Join-Path $work 'install-windows-endpoint.ps1') -RabbitDlpPackage $zip -ExpectedPackageSha256 $release.sha256 -WazuhManager $manager -WatchRoot @($config.watch_roots) -DlpControlPlaneUrl $config.control_plane_url
} finally {
  foreach ($name in @('package.zip', 'manifest.json', 'install-windows-endpoint.ps1', 'rabbitdlp-package-contract.ps1')) {
    Remove-Item -LiteralPath (Join-Path $work $name) -Force -ErrorAction SilentlyContinue
  }
  [IO.Directory]::Delete($work)
}
