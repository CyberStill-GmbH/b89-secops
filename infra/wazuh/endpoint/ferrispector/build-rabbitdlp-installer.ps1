# Local Windows build of the RabbitDLP wizard. -Architecture universal (default) builds the single
# installer for x64 and ARM64 that the one-click download serves (docs/33); x64/arm64 build the
# per-architecture wizard. -SignToolCommand passes an Inno Setup sign tool command line (for example
# 'signtool.exe sign /fd sha256 /tr http://timestamp.digicert.com /td sha256 /sha1 THUMBPRINT $f')
# so the installer and its uninstaller are Authenticode-signed; the result is then verified.
[CmdletBinding()]
param(
  [ValidateSet('universal', 'x64', 'arm64')]
  [string] $Architecture = 'universal',

  [ValidatePattern('^\d+\.\d+\.\d+$')]
  [string] $AppVersion = '1.4.0',

  [string] $SignToolCommand,

  [string] $OutputDirectory,

  [string] $InnoCompiler
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = $PSScriptRoot
$repo = (Resolve-Path (Join-Path $root '..\..\..\..')).Path
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $repo 'dist\rabbitdlp' }
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

if (-not $InnoCompiler) {
  $command = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue
  if ($command) { $InnoCompiler = $command.Source }
}
if (-not $InnoCompiler) {
  $knownCompilers = @(
    'C:\Program Files\Inno Setup 7\ISCC.exe',
    'C:\Program Files (x86)\Inno Setup 7\ISCC.exe',
    'C:\Program Files\Inno Setup 6\ISCC.exe',
    'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
  )
  $InnoCompiler = $knownCompilers | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
}
if (-not $InnoCompiler -or -not (Test-Path -LiteralPath $InnoCompiler -PathType Leaf)) {
  throw 'Inno Setup 6.4 or newer is required. Install it from https://jrsoftware.org/isdl.php or pass -InnoCompiler C:\path\ISCC.exe.'
}

$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ('rabbitdlp-build-' + [guid]::NewGuid().ToString('N'))
$packageBuilder = Join-Path $root 'build-windows-package.ps1'
$setupSource = Join-Path $root 'rabbitdlp-setup.iss'
$setupName = "RabbitDLP-Setup-Windows-$Architecture-$AppVersion.exe"
$payloadArchitectures = if ($Architecture -eq 'universal') { @('x64', 'arm64') } else { @($Architecture) }
$setupPath = Join-Path $OutputDirectory $setupName
$compileOutputDirectory = Join-Path $temporaryRoot 'compiled'
$compiledSetupPath = Join-Path $compileOutputDirectory $setupName

try {
  New-Item -ItemType Directory -Path $temporaryRoot, $compileOutputDirectory -Force | Out-Null
  $defines = @("/DAppVersion=$AppVersion", "/DOutputDirectory=$compileOutputDirectory")
  foreach ($payloadArchitecture in $payloadArchitectures) {
    $payloadPath = Join-Path $temporaryRoot ("RabbitDLP-Windows-$payloadArchitecture-payload.zip")
    & $packageBuilder -Architecture $payloadArchitecture -ProductVersion $AppVersion -OutputPath $payloadPath
    $payloadSha256 = (Get-FileHash -LiteralPath $payloadPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $payloadShaPath = $payloadPath + '.sha256'
    if (Test-Path -LiteralPath $payloadShaPath) { Remove-Item -LiteralPath $payloadShaPath -Force }
    if ($Architecture -eq 'universal') {
      $label = if ($payloadArchitecture -eq 'x64') { 'X64' } else { 'Arm64' }
      $defines += @("/DPayload${label}Path=$payloadPath", "/DPayload${label}Sha256=$payloadSha256")
    }
    else {
      $defines += @("/DArchitecture=$Architecture", "/DPayloadPath=$payloadPath", "/DPayloadSha256=$payloadSha256")
    }
  }
  if ($SignToolCommand) {
    $defines += @('/DSignToolCommand=1', "/Srabbitdlp=$SignToolCommand")
  }

  Push-Location $root
  try {
    & $InnoCompiler @defines $setupSource
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed with exit code $LASTEXITCODE." }
  }
  finally { Pop-Location }

  if (-not (Test-Path -LiteralPath $compiledSetupPath -PathType Leaf)) { throw 'The RabbitDLP installer was not produced.' }
  Move-Item -LiteralPath $compiledSetupPath -Destination $setupPath -Force
  $signature = Get-AuthenticodeSignature -LiteralPath $setupPath
  if ($SignToolCommand -and $signature.Status -ne 'Valid') {
    throw "The RabbitDLP installer signature is not valid ($($signature.Status))."
  }
  Write-Output ("Authenticode: {0}" -f $(if ($signature.Status -eq 'NotSigned') { 'sin firmar (no se configuró -SignToolCommand)' } else { $signature.Status }))
  $setupSha256 = (Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash.ToLowerInvariant()
  Set-Content -LiteralPath ($setupPath + '.sha256') -Value ($setupSha256 + '  ' + [IO.Path]::GetFileName($setupPath)) -Encoding ascii
  Write-Output "Created $setupPath (RabbitDLP $AppVersion, $Architecture, SHA-256: $setupSha256)."
}
finally {
  if (Test-Path -LiteralPath $temporaryRoot) { Remove-Item -LiteralPath $temporaryRoot -Recurse -Force }
}
