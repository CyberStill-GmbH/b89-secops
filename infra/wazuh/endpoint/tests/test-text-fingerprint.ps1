<#
  Text-v1 wiring in ferrispector.ps1. Loads the agent functions without starting the service and
  drives fingerprint, scan, and egress encryption through a stub rabbitdlp-protect.exe.
  powershell -NoProfile -ExecutionPolicy Bypass -File infra/wazuh/endpoint/tests/test-text-fingerprint.ps1
#>
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
  Write-Output 'SKIP: Windows agent text-fingerprint test'
  exit 0
}

function Assert-That {
  param([bool] $Condition, [string] $Message)
  if (-not $Condition) { throw "FALLO: $Message" }
}

$agentPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'ferrispector\ferrispector.ps1'
$protectPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'ferrispector\rabbitdlp-protect.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($agentPath, [ref]$null, [ref]$null)
foreach ($function in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
  . ([scriptblock]::Create($function.Extent.Text))
}
foreach ($statement in $ast.EndBlock.Statements) {
  $source = $statement.Extent.Text
  if ($source -match '^\$script:(FerrispectorLimits|StorageFlags|SkipReasons|CloudOfflineAttributes|EgressControl|RemovableDrives|CloudFolderPattern|FingerprintNames|ConsoleUser|GuardRoot|ProtectedPaths|ProtectedPathsDirty|LastGuardPublishAt|RuleLabels) =') { . ([scriptblock]::Create($source)) }
}
. $protectPath

$fp = 'text-v1:' + ('ab' * 32)
$root = Join-Path $env:TEMP ('text-v1-' + [guid]::NewGuid().ToString('N'))
$secretDir = Join-Path $root 'carpeta secreta'
$bin = Join-Path $root 'bin'
$data = Join-Path $root 'data'
$egress = Join-Path $root 'salida'
New-Item -ItemType Directory -Path $secretDir, $bin, $data, $egress | Out-Null
$secret = 'clausula reservada 88421'

$stub = @'
using System;
using System.IO;
using System.Reflection;

public class TextFingerprintStub {
  public static int Main(string[] args) {
    string joined = string.Join(" ", args);
    string dir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
    File.AppendAllText(Path.Combine(dir, "tool-log.txt"), joined + "\n");
    string input = null;
    for (int i = 0; i < args.Length - 1; i++) {
      if (args[i] == "--in") input = args[i + 1];
    }
    if (joined.IndexOf("fingerprint") >= 0) {
      if (input == null || !File.Exists(input)) {
        Console.WriteLine("{\"status\":\"failed\",\"code\":\"unreadable_document\"}");
        return 1;
      }
      string responsePath = Path.Combine(dir, "fingerprint-response.txt");
      if (!File.Exists(responsePath)) {
        Console.WriteLine("{\"status\":\"failed\",\"code\":\"extractor_failed\"}");
        return 1;
      }
      Console.WriteLine(File.ReadAllText(responsePath).Trim());
      return 0;
    }
    if (joined.IndexOf("check") >= 0) {
      Console.WriteLine("{\"status\":\"ok\"}");
      return 0;
    }
    if (joined.IndexOf(" protect") >= 0 || joined.StartsWith("protect ")) {
      Console.WriteLine("{\"status\":\"encrypted\",\"code\":\"ENCRYPTED\",\"protected_sha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}");
      return 0;
    }
    if (joined.IndexOf("extract-text") >= 0) {
      Console.WriteLine("{\"status\":\"skipped\"}");
      return 0;
    }
    return 0;
  }
}
'@
$compiled = Join-Path $bin 'stub.exe'
Add-Type -TypeDefinition $stub -OutputAssembly $compiled -OutputType ConsoleApplication -Language CSharp
Copy-Item -LiteralPath $compiled -Destination (Join-Path $bin 'yr.exe') -Force
Copy-Item -LiteralPath $compiled -Destination (Join-Path $bin 'rabbitdlp-protect.exe') -Force

function Set-Response {
  param([string] $Json)
  [IO.File]::WriteAllText((Join-Path $bin 'fingerprint-response.txt'), $Json)
  $log = Join-Path $bin 'tool-log.txt'
  if (Test-Path -LiteralPath $log) { Remove-Item -LiteralPath $log -Force }
}

function Get-AgentEvents {
  $path = Join-Path $data 'events.jsonl'
  if (-not (Test-Path -LiteralPath $path)) { return @() }
  @(Get-Content -LiteralPath $path | ForEach-Object { $_ | ConvertFrom-Json })
}

function Reset-Scan {
  param([string] $FileName, [byte[]] $Bytes)
  $path = Join-Path $secretDir $FileName
  [IO.File]::WriteAllBytes($path, $Bytes)
  $events = Join-Path $data 'events.jsonl'
  if (Test-Path -LiteralPath $events) { Remove-Item -LiteralPath $events -Force }
  $script:EventPath = $events
  $script:DataRoot = $data
  $script:YaraPath = Join-Path $bin 'yr.exe'
  $script:RulesPath = Join-Path $data 'rules.yarc'
  if (-not (Test-Path -LiteralPath $script:RulesPath)) { [IO.File]::WriteAllText($script:RulesPath, 'rules') }
  $script:EnabledRuleIds = @{}
  $script:FingerprintSet = @{}
  $script:TextFingerprintSet = @{ $fp = $true }
  $script:PolicyHash = 'f' * 64
  $script:QuarantineExactFingerprints = $true
  $script:ControlPlaneUrl = ''
  $script:RemotePolicyReady = $true
  $script:RabbitDlpOpaqueCode = $null
  $script:LastScanOutcome = $null
  return $path
}

function New-Bytes {
  param([string] $Prefix, [string] $Text)
  $prefixBytes = [Text.Encoding]::ASCII.GetBytes($Prefix)
  $textBytes = [Text.Encoding]::UTF8.GetBytes($Text)
  $all = New-Object byte[] ($prefixBytes.Length + $textBytes.Length)
  [Buffer]::BlockCopy($prefixBytes, 0, $all, 0, $prefixBytes.Length)
  [Buffer]::BlockCopy($textBytes, 0, $all, $prefixBytes.Length, $textBytes.Length)
  return ,$all
}
$pdf = New-Bytes -Prefix "%PDF-1.4`n" -Text "$secret`n"
$zip = New-Bytes -Prefix "PK" -Text $secret
# PK\x03\x04, not the two ASCII letters alone.
$zip = New-Object byte[] ($zip.Length + 2)
[Buffer]::BlockCopy((New-Bytes -Prefix "PK" -Text $secret), 0, $zip, 0, 2)
$zip[2] = 3
$zip[3] = 4
[Buffer]::BlockCopy((New-Bytes -Prefix "PK" -Text $secret), 2, $zip, 4, ((New-Bytes -Prefix "PK" -Text $secret).Length - 2))

# Answer mapping does not need a process.
$timed = ConvertTo-FerrispectorTextFingerprintAnswer ([pscustomobject]@{ status = 'failed'; code = 'timed_out' })
Assert-That ($timed.error -eq 'TEXT_FINGERPRINT_TIMEOUT') 'timed_out maps to the scan-error code'
$soft = ConvertTo-FerrispectorTextFingerprintAnswer ([pscustomobject]@{ status = 'failed'; code = 'no_text' })
Assert-That (-not $soft.error -and -not $soft.fingerprint) 'no_text is a soft miss'
$bad = ConvertTo-FerrispectorTextFingerprintAnswer ([pscustomobject]@{ status = 'failed'; code = 'USAGE' })
Assert-That ($bad.error -eq 'TEXT_FINGERPRINT_FAILED') 'USAGE is a hard failure'

$catalog = Join-Path $data 'fingerprints-text-v1.txt'
[IO.File]::WriteAllText($catalog, "# note`r`ntext-v1:" + ('AB' * 32) + "`nnot-a-hash`n")
$threw = $false
try { Read-FerrispectorTextFingerprints -Path $catalog } catch { $threw = $true }
Assert-That $threw 'a bad local text catalog is refused'
[IO.File]::WriteAllText($catalog, "# note`ntext-v1:" + ('AB' * 32) + "`n")
$loaded = Read-FerrispectorTextFingerprints -Path $catalog
Assert-That ($loaded.ContainsKey($fp) -and $loaded.Count -eq 1) 'the local catalog is normalized'
Assert-That ((Read-FerrispectorTextFingerprints -Path (Join-Path $data 'missing.txt')).Count -eq 0) 'a missing catalog is empty'

$missing = Get-FerrispectorOptionalPolicyList -Policy ([pscustomobject]@{}) -Name 'fingerprintsTextV1'
Assert-That ($null -eq $missing) 'an omitted fingerprintsTextV1 stays omitted'
$singleJson = '{"fingerprintsTextV1":["' + $fp + '"]}' | ConvertFrom-Json
$single = Get-FerrispectorOptionalPolicyList -Policy $singleJson -Name 'fingerprintsTextV1'
$split = @($single | Where-Object { $_ -notmatch '^text-v1:[0-9a-fA-F]{64}$' })
Assert-That ($single.Count -eq 1 -and $split.Count -eq 0 -and @($single)[0] -eq $fp) 'a one-element JSON array stays one fingerprint'
$emptyJson = '{"fingerprintsTextV1":[]}' | ConvertFrom-Json
$emptyList = Get-FerrispectorOptionalPolicyList -Policy $emptyJson -Name 'fingerprintsTextV1'
Assert-That ($null -ne $emptyList -and @($emptyList).Count -eq 0) 'an empty JSON array is an empty catalog'
$nullJson = '{"fingerprintsTextV1":null}' | ConvertFrom-Json
$nullList = Get-FerrispectorOptionalPolicyList -Policy $nullJson -Name 'fingerprintsTextV1'
Assert-That ($null -ne $nullList -and @($nullList).Count -eq 0) 'a present null clears the catalog; PowerShell 5.1 cannot tell it from []'
$script:TextFingerprintSet = @{}
$kept = Get-FerrispectorAppliedTextFingerprints -PolicyList $null
Assert-That ($null -ne $kept -and @($kept).Count -eq 0) 'an omitted field keeps an empty local catalog as an empty list'
$cleared = Get-FerrispectorAppliedTextFingerprints -PolicyList $emptyList
Assert-That ($null -ne $cleared -and @($cleared).Count -eq 0) 'a present empty catalog stays an empty list'

$script:RulesHash = '11' * 32
Set-FerrispectorPolicyState -EnabledRuleIds @() -Fingerprints @() -TextFingerprints @() `
  -QuarantineExactFingerprints $false -UsbControl @{} -Revision 1 -Version '1.0.0'
$emptyHash = $script:PolicyHash
Set-FerrispectorPolicyState -EnabledRuleIds @() -Fingerprints @() -TextFingerprints @() `
  -QuarantineExactFingerprints $false -UsbControl @{} -Revision 1 -Version '1.0.0'
Assert-That ($script:PolicyHash -eq $emptyHash) 'an empty text catalog does not change the policy hash'
Set-FerrispectorPolicyState -EnabledRuleIds @() -Fingerprints @() -TextFingerprints @($fp.ToUpperInvariant()) `
  -QuarantineExactFingerprints $false -UsbControl @{} -Revision 1 -Version '1.0.0'
Assert-That ($script:PolicyHash -ne $emptyHash) 'a text catalog changes the policy hash'
Assert-That ($script:TextFingerprintSet.ContainsKey($fp)) 'policy values are stored in lowercase'
$threw = $false
try {
  Set-FerrispectorPolicyState -EnabledRuleIds @() -Fingerprints @() -TextFingerprints @('sha-only') `
    -QuarantineExactFingerprints $false -UsbControl @{} -Revision 1 -Version '1.0.0'
} catch { $threw = $true }
Assert-That $threw 'a bare SHA-256 is not a text fingerprint'

$script:TextFingerprintCatalogPath = $catalog
Write-FerrispectorTextFingerprintCatalog -Values @($fp) -Revision 9
$roundTrip = Read-FerrispectorTextFingerprints -Path $catalog
Assert-That ($roundTrip.ContainsKey($fp)) 'the catalog file round-trips'
Assert-That ((Get-Content -LiteralPath $catalog -Raw) -notmatch $secret) 'the catalog file has no document text'

Set-Response ('{"status":"fingerprinted","fingerprint":"' + $fp + '"}')
$file = Reset-Scan -FileName 'acuerdo-interno.pdf' -Bytes $pdf
Invoke-FerrispectorScan -Path $file
$found = @(Get-AgentEvents | Where-Object { $_.event_type -eq 'match' })
Assert-That ($found.Count -eq 1 -and $found[0].yara_rule_id -eq 'B89_DLP_TEXT_FINGERPRINT' -and $found[0].text_fingerprint -eq $fp) 'a catalog match alerts'
Assert-That (-not ($found[0].PSObject.Properties.Name -contains 'quarantine_status')) 'a text match is not quarantined'
Assert-That (Test-Path -LiteralPath $file) 'the file stays in place'
$raw = [IO.File]::ReadAllText((Join-Path $data 'events.jsonl'))
# B89: los hallazgos llevan file_path/file_name a propósito (evidencia 1.4.x); nunca el contenido.
foreach ($hidden in @($secret)) {
  Assert-That ($raw.IndexOf($hidden) -lt 0) "event leaked $hidden"
}

Set-Response '{"status":"failed","code":"no_text"}'
$file = Reset-Scan -FileName 'acuerdo-interno.pdf' -Bytes $pdf
$script:QuarantineExactFingerprints = $false
$hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
$script:FingerprintSet[$hash] = $true
Invoke-FerrispectorScan -Path $file
$found = @(Get-AgentEvents)
Assert-That (@($found | Where-Object { $_.yara_rule_id -eq 'B89_DLP_EXACT_FILE_FINGERPRINT' }).Count -eq 1) 'exact SHA-256 still matches after a soft miss'
Assert-That (@($found | Where-Object { $_.event_type -eq 'scan_error' }).Count -eq 0) 'a soft miss is not a scan error'
Assert-That (Test-Path -LiteralPath $file) 'a soft miss does not remove the file'

Set-Response '{"status":"failed","code":"invalid_document"}'
$file = Reset-Scan -FileName 'acuerdo-interno.pdf' -Bytes $pdf
Invoke-FerrispectorScan -Path $file
$found = @(Get-AgentEvents)
Assert-That ($found.Count -eq 1 -and $found[0].event_type -eq 'scan_error' -and $found[0].error_code -eq 'TEXT_FINGERPRINT_INVALID') 'invalid_document is a scan error'
Assert-That (Test-Path -LiteralPath $file) 'a fingerprint failure does not quarantine'
$log = Get-Content -LiteralPath (Join-Path $bin 'tool-log.txt')
Assert-That (@($log | Where-Object { $_ -like 'protect *' }).Count -eq 0) 'a failure does not call protect'

Set-Response ('{"status":"fingerprinted","fingerprint":"' + $fp + '"}')
$plain = Reset-Scan -FileName 'notas.txt' -Bytes ([Text.Encoding]::UTF8.GetBytes($secret))
Invoke-FerrispectorScan -Path $plain
Assert-That (@(Get-AgentEvents).Count -eq 0) 'a plain file is not fingerprinted'
$plainLog = @()
if (Test-Path -LiteralPath (Join-Path $bin 'tool-log.txt')) { $plainLog = @(Get-Content -LiteralPath (Join-Path $bin 'tool-log.txt')) }
Assert-That (@($plainLog | Where-Object { $_ -like 'fingerprint *' }).Count -eq 0) 'a plain file does not start the helper'

Set-Response ('{"status":"fingerprinted","fingerprint":"' + $fp + '"}')
$file = Reset-Scan -FileName 'acuerdo-interno.pdf' -Bytes $pdf
$script:TextFingerprintSet = @{}
Invoke-FerrispectorScan -Path $file
Assert-That (@(Get-AgentEvents).Count -eq 0) 'an empty catalog does not alert'
$emptyLog = @()
if (Test-Path -LiteralPath (Join-Path $bin 'tool-log.txt')) { $emptyLog = @(Get-Content -LiteralPath (Join-Path $bin 'tool-log.txt')) }
Assert-That (@($emptyLog | Where-Object { $_ -like 'fingerprint *' }).Count -eq 0) 'an empty catalog does not start the helper'

# Egress: a match is a reason to encrypt. A hard failure is not.
$recipient = 'age1' + ('a' * 58)
$leaving = Join-Path $egress 'informe.docx'
[IO.File]::WriteAllBytes($leaving, $zip)
$script:FerrispectorConfig = [pscustomobject]@{
  protect_mode = 'egress'
  protect_recipient = $recipient
  egress_roots = @($egress)
}
Initialize-RabbitDlpProtection -Config $script:FerrispectorConfig -ToolPath (Join-Path $bin 'rabbitdlp-protect.exe')
Assert-That ($script:Protection.ready) 'egress protection is ready'
Set-Response ('{"status":"fingerprinted","fingerprint":"' + $fp + '"}')
Reset-Scan -FileName 'unused.pdf' -Bytes $pdf | Out-Null
$script:TextFingerprintSet = @{ $fp = $true }
$script:QuarantineExactFingerprints = $false
Invoke-FerrispectorScan -Path $leaving -Protect
$found = @(Get-AgentEvents)
$protection = @($found | Where-Object { $_.event_type -eq 'file_protection' })
Assert-That ($protection.Count -eq 1 -and $protection[0].yara_rule_id -eq 'B89_DLP_TEXT_FINGERPRINT' -and $protection[0].protect_status -eq 'encrypted') 'a text match on egress is encrypted'
Assert-That (Test-Path -LiteralPath $leaving) 'the stub leaves the plaintext so the test can see it was not deleted by the agent'
$logged = @(Get-Content -LiteralPath (Join-Path $bin 'tool-log.txt'))
Assert-That (@($logged | Where-Object { $_ -like 'protect *' }).Count -eq 1) 'protect was invoked once'
$egressRaw = [IO.File]::ReadAllText((Join-Path $data 'events.jsonl'))
foreach ($hidden in @($secret)) {  # B89: nombre y ruta del archivo van en la evidencia
  Assert-That ($egressRaw.IndexOf($hidden) -lt 0) "egress event leaked $hidden"
}

Set-Response '{"status":"failed","code":"extractor_failed"}'
if (Test-Path -LiteralPath (Join-Path $data 'events.jsonl')) { Remove-Item -LiteralPath (Join-Path $data 'events.jsonl') -Force }
if (Test-Path -LiteralPath (Join-Path $bin 'tool-log.txt')) { Remove-Item -LiteralPath (Join-Path $bin 'tool-log.txt') -Force }
Invoke-FerrispectorScan -Path $leaving -Protect
$found = @(Get-AgentEvents)
Assert-That (@($found | Where-Object { $_.event_type -eq 'scan_error' -and $_.error_code -eq 'TEXT_FINGERPRINT_FAILED' }).Count -eq 1) 'extractor_failed is a scan error on egress'
Assert-That (@($found | Where-Object { $_.event_type -eq 'file_protection' }).Count -eq 0) 'a fingerprint failure does not encrypt'
$logged = @(Get-Content -LiteralPath (Join-Path $bin 'tool-log.txt'))
Assert-That (@($logged | Where-Object { $_ -like 'protect *' }).Count -eq 0) 'protect was not invoked'

Remove-Item -LiteralPath $root -Recurse -Force
Write-Output 'PASS: text-v1 fingerprint en ferrispector.ps1'
