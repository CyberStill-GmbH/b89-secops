[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('Watch', 'Scan', 'Check')]
  [string] $Mode,

  [Parameter(Mandatory = $true)]
  [string] $ConfigPath,

  [string] $ScanPath
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
. (Join-Path $PSScriptRoot 'rabbitdlp-device-control.ps1')
. (Join-Path $PSScriptRoot 'rabbitdlp-quarantine.ps1')
. (Join-Path $PSScriptRoot 'rabbitdlp-protect.ps1')

# The task runs Windows PowerShell 5.1, whose Add-Type uses the .NET Framework C# 5 compiler and
# treats warnings as errors. A symbolic «#pragma warning disable SYSLIB0014» is an invalid number
# there: Add-Type failed and the agent died before its first heartbeat («Sin conexión»).
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;

#pragma warning disable 618
public sealed class B89FerrispectorHeartbeat : IDisposable
{
    private readonly string url;
    private readonly string token;
    private readonly string eventPath;
    private readonly string agentVersion;
    private readonly string agentPlatform;
    private readonly Timer timer;
    private int active;
    private int disposed;

    public B89FerrispectorHeartbeat(string controlPlaneUrl, string agentToken, string outputPath,
        string installedVersion, string installedPlatform)
    {
        url = controlPlaneUrl.TrimEnd('/') + "/api/dlp/agent/heartbeat";
        token = agentToken;
        eventPath = outputPath;
        agentVersion = installedVersion;
        agentPlatform = installedPlatform;
        timer = new Timer(Ping, null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(30));
    }

    private void Ping(object state)
    {
        if (Volatile.Read(ref disposed) != 0 || Interlocked.CompareExchange(ref active, 1, 0) != 0) return;
        try
        {
            var request = (HttpWebRequest)WebRequest.Create(url);
            request.Method = "POST";
            request.Headers[HttpRequestHeader.Authorization] = "Bearer " + token;
            // HttpWebRequest sends no User-Agent; the AWS load balancer's WAF answers 403 to such
            // requests before they reach the API, which the agent then reported as a rejected
            // credential while policy polls (Invoke-RestMethod, with a User-Agent) still worked.
            request.UserAgent = "RabbitDLP-Agent/1.1 (Windows; heartbeat)";
            // Installed package version (manifest.json), shown per endpoint in the console.
            if (!String.IsNullOrEmpty(agentVersion)) request.Headers["X-RabbitDLP-Agent-Version"] = agentVersion;
            if (!String.IsNullOrEmpty(agentPlatform)) request.Headers["X-RabbitDLP-Platform"] = agentPlatform;
            request.ContentLength = 0;
            request.Timeout = 15000;
            request.ReadWriteTimeout = 15000;
            using (var response = (HttpWebResponse)request.GetResponse()) { }
        }
        catch (WebException error)
        {
            var response = error.Response as HttpWebResponse;
            var status = response != null ? (int)response.StatusCode : 0;
            if (response != null) response.Dispose();
            if (status == 404)
            {
                // Older API without /heartbeat, or a revoked endpoint. Back off instead of going
                // silent forever: policy polls still refresh liveness, and a later API deploy is
                // picked up without restarting the agent.
                timer.Change(TimeSpan.FromMinutes(10), TimeSpan.FromSeconds(30));
                return;
            }
            var code = status == 401 || status == 403 ? "DLP_CREDENTIAL_REJECTED" : "DLP_HEARTBEAT_UNAVAILABLE";
            try
            {
                var line = "{\"integration\":\"b89_ferrispector\",\"event_type\":\"heartbeat_error\",\"error_code\":\"" + code + "\",\"observed_at\":\"" + DateTime.UtcNow.ToString("o") + "\"}";
                AppendEvent(eventPath, line);
            }
            catch { }
        }
        catch
        {
            try
            {
                var line = "{\"integration\":\"b89_ferrispector\",\"event_type\":\"heartbeat_error\",\"error_code\":\"DLP_HEARTBEAT_UNAVAILABLE\",\"observed_at\":\"" + DateTime.UtcNow.ToString("o") + "\"}";
                AppendEvent(eventPath, line);
            }
            catch { }
        }
        finally { Interlocked.Exchange(ref active, 0); }
    }

    public static void AppendEvent(string path, string line)
    {
        var directory = Path.GetDirectoryName(path);
        if (!String.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        using (var mutex = new Mutex(false, "Local\\B89FerrispectorEvents"))
        {
            if (!mutex.WaitOne(TimeSpan.FromSeconds(5))) throw new IOException("Event writer is busy.");
            try
            {
                var bytes = new UTF8Encoding(false).GetBytes(line + Environment.NewLine);
                using (var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
                {
                    stream.Write(bytes, 0, bytes.Length);
                    stream.Flush();
                }
            }
            finally { mutex.ReleaseMutex(); }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) == 0) timer.Dispose();
    }
}
'@

function Write-FerrispectorEvent {
  param([Parameter(Mandatory = $true)][hashtable] $Event)
  $Event['observed_at'] = [DateTime]::UtcNow.ToString('o')
  $line = $Event | ConvertTo-Json -Compress -Depth 6
  try {
    # Same named mutex as the heartbeat timer's AppendEvent, so rotation never interleaves with
    # its writes. Rename-based rotation keeps Wazuh's localfile on the configured path; UTF-8
    # without BOM so a freshly rotated file does not start with a BOM.
    $mutex = [Threading.Mutex]::new($false, 'Local\B89FerrispectorEvents')
    try {
      if (-not $mutex.WaitOne([TimeSpan]::FromSeconds(5))) { throw 'Event writer is busy.' }
      try {
        $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $script:EventPath))
        $script:StorageFlags.RotationFailed = -not (Invoke-FerrispectorRotation -Path $script:EventPath `
          -MaxBytes (Get-FerrispectorLimit 'events_max_bytes') -MaxFiles (Get-FerrispectorLimit 'events_max_files'))
        [IO.File]::AppendAllText($script:EventPath, $line + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
      }
      finally { $mutex.ReleaseMutex() }
    }
    finally { $mutex.Dispose() }
  }
  catch {
    # A full disk must not stop the agent: count it and report it in storage_health and the ack.
    $script:StorageFlags.EventWriteFailures++
  }
}

# Local storage limits (config.json keys, all optional): default, minimum, maximum.
$script:FerrispectorLimits = @{
  events_max_bytes = @(10MB, 1MB, 1GB)
  events_max_files = @(5, 1, 20)
  diagnostics_max_bytes = @(2MB, 256KB, 100MB)
  diagnostics_max_files = @(3, 1, 10)
  quarantine_max_bytes = @(1GB, 16MB, 1TB)
  min_free_bytes = @(512MB, 0, 1TB)
  scan_summary_interval_minutes = @(60, 0, 1440)
  coverage_failed_files_threshold = @(5, 1, 1000000)
  coverage_inaccessible_roots_threshold = @(1, 1, 256)
  coverage_inaccessible_dirs_threshold = @(1, 1, 1000000)
}
$script:StorageFlags = @{ EventWriteFailures = 0; RotationFailed = $false; QuarantineBlocked = $null; LastStatus = $null; LastCode = $null; LastEmitted = [DateTime]::MinValue }
$script:SkipReasons = @('symlink', 'reparse_point', 'not_regular', 'policy_not_ready', 'vanished')

function Get-FerrispectorLimit {
  param([Parameter(Mandatory = $true)][string] $Name)
  $spec = $script:FerrispectorLimits[$Name]
  $value = $null
  if ($script:FerrispectorConfig) { $value = $script:FerrispectorConfig.$Name }
  if (-not ($value -is [int] -or $value -is [long])) { return [long]$spec[0] }
  return [long][Math]::Max([long]$spec[1], [Math]::Min([long]$spec[2], [long]$value))
}

function Invoke-FerrispectorRotation {
  param([string] $Path, [long] $MaxBytes, [int] $MaxFiles)
  try {
    $info = [IO.FileInfo]::new($Path)
    if (-not $info.Exists -or $info.Length -lt $MaxBytes) { return $true }
    for ($index = 20; $index -ge $MaxFiles; $index--) {
      if ([IO.File]::Exists("$Path.$index")) { [IO.File]::Delete("$Path.$index") }
    }
    for ($index = $MaxFiles - 1; $index -ge 1; $index--) {
      if ([IO.File]::Exists("$Path.$index")) { [IO.File]::Move("$Path.$index", "$Path.$($index + 1)") }
    }
    [IO.File]::Move($Path, "$Path.1")
    return $true
  }
  catch { return $false }
}

function Write-FerrispectorDiagnostic {
  # Codes and exception types only: messages can carry paths, and secrets never belong here.
  param([Parameter(Mandatory = $true)][string] $Code, $ErrorRecord)
  try {
    $record = [ordered]@{ at = [DateTime]::UtcNow.ToString('o'); code = $Code }
    if ($ErrorRecord) {
      $record.error_type = $ErrorRecord.Exception.GetType().Name
      $response = $ErrorRecord.Exception.Response
      if ($response -and $response.StatusCode) { $record.http_status = [int]$response.StatusCode }
    }
    $path = Join-Path $script:DataRoot 'diagnostics.log'
    $null = Invoke-FerrispectorRotation -Path $path -MaxBytes (Get-FerrispectorLimit 'diagnostics_max_bytes') `
      -MaxFiles (Get-FerrispectorLimit 'diagnostics_max_files')
    [IO.File]::AppendAllText($path, (($record | ConvertTo-Json -Compress) + "`n"), [Text.UTF8Encoding]::new($false))
  }
  catch { }
}

function Get-FerrispectorQuarantineUsage {
  $objects = Join-Path $script:DataRoot 'quarantine\objects'
  $usage = @{ bytes = [long]0; items = 0 }
  if (Test-Path -LiteralPath $objects -PathType Container) {
    foreach ($file in [IO.DirectoryInfo]::new($objects).GetFiles()) { $usage.bytes += $file.Length; $usage.items++ }
  }
  return $usage
}

function Get-FerrispectorFreeBytes {
  try { return [long]([IO.DriveInfo]::new([IO.Path]::GetPathRoot($script:DataRoot)).AvailableFreeSpace) }
  catch { return $null }
}

function Get-FerrispectorQuarantineBlock {
  # Never delete quarantined evidence to make room: refuse the new action and report it instead.
  param([long] $Incoming)
  if ((Get-FerrispectorQuarantineUsage).bytes + $Incoming -gt (Get-FerrispectorLimit 'quarantine_max_bytes')) { return 'QUARANTINE_LIMIT_REACHED' }
  $free = Get-FerrispectorFreeBytes
  if ($null -ne $free -and $free - $Incoming -lt (Get-FerrispectorLimit 'min_free_bytes')) { return 'LOW_DISK_SPACE' }
  return $null
}

function Send-FerrispectorStorageHealth {
  # storage_health (rule 101125) on every status change and hourly while degraded.
  $usage = Get-FerrispectorQuarantineUsage
  $free = Get-FerrispectorFreeBytes
  $code = $null
  if ($script:StorageFlags.EventWriteFailures -gt 0) { $code = 'EVENTS_WRITE_FAILED' }
  elseif ($null -ne $free -and $free -lt (Get-FerrispectorLimit 'min_free_bytes')) { $code = 'LOW_DISK_SPACE' }
  elseif ($script:StorageFlags.QuarantineBlocked) { $code = $script:StorageFlags.QuarantineBlocked }
  elseif ($usage.bytes -ge (Get-FerrispectorLimit 'quarantine_max_bytes')) { $code = 'QUARANTINE_LIMIT_REACHED' }
  elseif ($script:StorageFlags.RotationFailed) { $code = 'EVENTS_ROTATION_FAILED' }
  $status = if ($code) { 'degraded' } else { 'ok' }
  $changed = ($status -ne $script:StorageFlags.LastStatus -or $code -ne $script:StorageFlags.LastCode) -and
    -not ($null -eq $script:StorageFlags.LastStatus -and $status -eq 'ok')
  $repeat = $status -eq 'degraded' -and ([DateTime]::UtcNow - $script:StorageFlags.LastEmitted).TotalMinutes -ge 60
  $health = @{
    storage_status = $status
    storage_code = $code
    disk_free_bytes = if ($null -eq $free) { [long]-1 } else { $free }
    min_free_bytes = Get-FerrispectorLimit 'min_free_bytes'
    quarantine_bytes = $usage.bytes
    quarantine_items = $usage.items
    quarantine_max_bytes = Get-FerrispectorLimit 'quarantine_max_bytes'
    events_write_failures = $script:StorageFlags.EventWriteFailures
  }
  if ($changed -or $repeat) {
    $event = @{ integration = 'b89_ferrispector'; event_type = 'storage_health'; endpoint = $env:COMPUTERNAME }
    foreach ($key in $health.Keys) { $event[$key] = $health[$key] }
    Write-FerrispectorEvent $event
    $script:StorageFlags.LastEmitted = [DateTime]::UtcNow
  }
  $script:StorageFlags.LastStatus = $status
  $script:StorageFlags.LastCode = $code
  $script:StorageFlags.EventWriteFailures = 0
  $script:StorageFlags.QuarantineBlocked = $null
  return $health
}

function New-FerrispectorScan {
  param([Parameter(Mandatory = $true)][string] $Trigger)
  $skipped = @{}
  foreach ($reason in $script:SkipReasons) { $skipped[$reason] = 0 }
  $revision = 0
  if ($script:PolicyRevision) { $revision = [int]$script:PolicyRevision }
  return @{
    trigger = $Trigger; started_at = [DateTime]::UtcNow.ToString('o'); clock = [Diagnostics.Stopwatch]::StartNew()
    roots_configured = @($script:WatchRoots).Count; roots_inaccessible = 0; directories_inaccessible = 0
    files_examined = 0; files_failed = 0; files_cache_hits = 0; skipped = $skipped
    policy_revision = $revision; policy_sha256 = [string]$script:PolicyHash
  }
}

function Add-FerrispectorScanOutcome {
  param([Parameter(Mandatory = $true)] $Scan, [Parameter(Mandatory = $true)][string] $Outcome)
  switch ($Outcome) {
    'examined' { $Scan.files_examined++ }
    'failed' { $Scan.files_failed++ }
    'cache_hit' { $Scan.files_cache_hits++ }
    default { if ($Scan.skipped.ContainsKey($Outcome)) { $Scan.skipped[$Outcome]++ } }
  }
}

function Complete-FerrispectorScan {
  # Aggregated per-cycle summary (rules 101123-101124): counts only, never paths or names. The
  # control plane always gets the latest cycle in the ack; the SIEM gets it on startup, policy
  # change, resync, status change and at least every scan_summary_interval_minutes.
  param([Parameter(Mandatory = $true)] $Scan)
  $storage = Send-FerrispectorStorageHealth
  $reason = 'none'
  if ($Scan.roots_inaccessible -ge (Get-FerrispectorLimit 'coverage_inaccessible_roots_threshold')) { $reason = 'roots_inaccessible' }
  elseif ($Scan.files_failed -ge (Get-FerrispectorLimit 'coverage_failed_files_threshold')) { $reason = 'read_failures' }
  elseif ($Scan.directories_inaccessible -ge (Get-FerrispectorLimit 'coverage_inaccessible_dirs_threshold')) { $reason = 'directories_inaccessible' }
  $coverage = if ($reason -eq 'none') { 'complete' } else { 'degraded' }
  $completedAt = [DateTime]::UtcNow.ToString('o')
  $skippedTotal = [long]0
  foreach ($reasonName in $script:SkipReasons) { $skippedTotal += $Scan.skipped[$reasonName] }
  $event = @{
    integration = 'b89_ferrispector'; event_type = 'scan_summary'; endpoint = $env:COMPUTERNAME
    scan_trigger = $Scan.trigger; scan_started_at = $Scan.started_at; scan_completed_at = $completedAt
    scan_duration_ms = [long]$Scan.clock.ElapsedMilliseconds
    roots_configured = $Scan.roots_configured; roots_inaccessible = $Scan.roots_inaccessible
    directories_inaccessible = $Scan.directories_inaccessible
    files_examined = $Scan.files_examined; files_skipped = $skippedTotal; files_failed = $Scan.files_failed
    files_cache_hits = $Scan.files_cache_hits; policy_revision = $Scan.policy_revision; policy_sha256 = $Scan.policy_sha256
    coverage_status = $coverage; coverage_reason = $reason
    storage_status = $storage.storage_status; storage_code = if ($storage.storage_code) { $storage.storage_code } else { 'none' }
  }
  foreach ($reasonName in $script:SkipReasons) { $event['skipped_' + $reasonName] = $Scan.skipped[$reasonName] }
  $script:LastScanSummary = [ordered]@{
    trigger = $Scan.trigger; startedAt = $Scan.started_at; completedAt = $completedAt
    durationMs = $event.scan_duration_ms; rootsConfigured = $Scan.roots_configured
    rootsInaccessible = $Scan.roots_inaccessible; directoriesInaccessible = $Scan.directories_inaccessible
    filesExamined = $Scan.files_examined; filesSkipped = $skippedTotal; filesFailed = $Scan.files_failed
    cacheHits = $Scan.files_cache_hits
    skippedByReason = [ordered]@{
      symlink = $Scan.skipped['symlink']; reparsePoint = $Scan.skipped['reparse_point']
      notRegular = $Scan.skipped['not_regular']; policyNotReady = $Scan.skipped['policy_not_ready']
      vanished = $Scan.skipped['vanished']
    }
    policyRevision = $Scan.policy_revision; storageStatus = $storage.storage_status; storageCode = $storage.storage_code
  }
  $status = "$coverage/$($storage.storage_status)"
  $interval = Get-FerrispectorLimit 'scan_summary_interval_minutes'
  if ($Scan.trigger -ne 'periodic' -or $status -ne $script:LastSummaryStatus -or
      ([DateTime]::UtcNow - $script:LastSummaryEmittedAt).TotalMinutes -ge $interval) {
    Write-FerrispectorEvent $event
    $script:LastSummaryEmittedAt = [DateTime]::UtcNow
    $script:LastSummaryStatus = $status
  }
}

function Get-FerrispectorDocumentRuleIds {
  # Second pass over the text inside Office, PDF and ZIP files, only where the file may be encrypted.
  param([Parameter(Mandatory = $true)][string] $Path)
  $script:RabbitDlpOpaqueCode = $null
  if (-not (Test-RabbitDlpDocument -Path $Path)) { return @() }
  $textPath = Export-RabbitDlpDocumentText -Path $Path -DataRoot $script:DataRoot
  if (-not $textPath) { return @() }
  try {
    $output = @(& $script:YaraPath scan --compiled-rules --output-format=ndjson -m -g $script:RulesPath $textPath 2>$null)
    return @($output | Where-Object { $_ -is [string] -and $_.Trim() } | ForEach-Object { ($_ | ConvertFrom-Json).rules } |
      ForEach-Object { [string]$_.identifier } | Where-Object { $_ -and $script:EnabledRuleIds.ContainsKey($_) } | Select-Object -Unique)
  }
  finally { Remove-Item -LiteralPath $textPath -Force -ErrorAction SilentlyContinue }
}

function Invoke-FerrispectorScan {
  # -Protect: the file was just written or moved, so it may be encrypted if it is leaving the host.
  # A full pass never sets it. -AlreadyReported: a retry whose findings already reached the SIEM.
  param([Parameter(Mandatory = $true)][string] $Path, [switch] $Protect, [switch] $LastAttempt, [switch] $AlreadyReported)
  $fullPath = [IO.Path]::GetFullPath($Path)
  $channel = if ($Protect) { Get-RabbitDlpProtectChannel -Path $fullPath } else { $null }
  if ($fullPath.StartsWith((Join-Path $script:DataRoot 'quarantine\'), [StringComparison]::OrdinalIgnoreCase) -or
      $fullPath.StartsWith((Join-Path $script:DataRoot 'extract\'), [StringComparison]::OrdinalIgnoreCase)) {
    $script:LastScanOutcome = 'excluded'
    return
  }
  # Outcome for the cycle summary: examined, failed or a skip reason.
  $script:LastScanOutcome = 'vanished'
  if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { return }
  $script:LastScanOutcome = 'policy_not_ready'
  if ($script:ControlPlaneUrl -and -not $script:RemotePolicyReady) { return }
  $item = Get-Item -LiteralPath $fullPath -Force
  $script:LastScanOutcome = 'reparse_point'
  if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    # A OneDrive file already on disk carries a cloud reparse tag but is not a link. Anything that
    # is a link, or that reading would download (Offline, RecallOnOpen, RecallOnDataAccess), stays out.
    if (-not $channel -or $item.LinkType -or ([int]$item.Attributes -band 0x441000) -ne 0) { return }
  }
  $script:LastScanOutcome = 'examined'

  $fileHash = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
  $fingerprintEvent = $null
  if ($script:FingerprintSet.ContainsKey($fileHash)) {
    $fingerprintEvent = @{
      integration = 'b89_ferrispector'
      event_type = 'match'
      endpoint = $env:COMPUTERNAME
      yara_rule_id = 'B89_DLP_EXACT_FILE_FINGERPRINT'
      file_sha256 = $fileHash
      file_extension = $item.Extension.ToLowerInvariant()
      file_size_bytes = [long]$item.Length
      policy_sha256 = $script:PolicyHash
    }
  }

  $ruleEvents = [Collections.Generic.List[hashtable]]::new()
  $script:RabbitDlpOpaqueCode = $null
  # yr 1.x: --compiled-rules is a flag and RULES_PATH is variadic, so all options go before the two
  # positionals. The old order failed every scan with "unexpected argument" (YARA_X_SCAN_FAILED).
  $output = @(& $script:YaraPath scan --compiled-rules --output-format=ndjson -m -g $script:RulesPath $fullPath 2>$null)
  $exitCode = $LASTEXITCODE
  if ($exitCode -ne 0) {
    $script:LastScanOutcome = 'failed'
    Write-FerrispectorEvent @{
      integration = 'b89_ferrispector'
      event_type = 'scan_error'
      file_sha256 = $fileHash
      file_extension = $item.Extension.ToLowerInvariant()
      error_code = 'YARA_X_SCAN_FAILED'
    }
  } else { foreach ($line in $output) {
    if (-not ($line -is [string]) -or [string]::IsNullOrWhiteSpace($line)) { continue }
    try { $result = $line | ConvertFrom-Json -ErrorAction Stop }
    catch {
      $script:LastScanOutcome = 'failed'
      Write-FerrispectorEvent @{
        integration = 'b89_ferrispector'
        event_type = 'scan_error'
        file_sha256 = $fileHash
        file_extension = $item.Extension.ToLowerInvariant()
        error_code = 'YARA_X_OUTPUT_INVALID'
      }
      continue
    }
    $ruleIds = @($result.rules | ForEach-Object { $_.identifier } | Where-Object { $_ })
    $ruleIds = @($ruleIds | Where-Object { $script:EnabledRuleIds.ContainsKey([string]$_) })
    if ($ruleIds.Count -eq 0) { continue }
    foreach ($ruleId in $ruleIds) {
      $ruleEvents.Add(@{
        integration = 'b89_ferrispector'
        event_type = 'match'
        endpoint = $env:COMPUTERNAME
        yara_rule_id = [string]$ruleId
        file_sha256 = $fileHash
        file_extension = $item.Extension.ToLowerInvariant()
        file_size_bytes = [long]$item.Length
        policy_sha256 = $script:PolicyHash
      })
    }
  } }

  if ($channel -and $exitCode -eq 0) {
    $known = @($ruleEvents | ForEach-Object { $_.yara_rule_id })
    foreach ($ruleId in @(Get-FerrispectorDocumentRuleIds -Path $fullPath | Where-Object { $_ -notin $known })) {
      $ruleEvents.Add(@{
        integration = 'b89_ferrispector'
        event_type = 'match'
        endpoint = $env:COMPUTERNAME
        yara_rule_id = $ruleId
        file_sha256 = $fileHash
        file_extension = $item.Extension.ToLowerInvariant()
        file_size_bytes = [long]$item.Length
        policy_sha256 = $script:PolicyHash
      })
    }
  }

  $quarantined = $false
  if ($fingerprintEvent) {
    if ($script:QuarantineExactFingerprints) {
      $blocked = Get-FerrispectorQuarantineBlock -Incoming ([long]$item.Length)
      if ($blocked) {
        $script:StorageFlags.QuarantineBlocked = $blocked
        $result = @{ status = 'failed'; id = $null; code = 'QUARANTINE_SPACE_LIMIT' }
      }
      else { $result = Move-RabbitDlpFileToQuarantine -Path $fullPath -Sha256 $fileHash -DataRoot $script:DataRoot }
      $fingerprintEvent['quarantine_status'] = $result.status
      if ($result.status -eq 'failed') { $script:LastScanOutcome = 'failed' }
      if ($result.id) { $fingerprintEvent['quarantine_id'] = $result.id }
      $fingerprintEvent['action_code'] = $result.code
      $quarantined = $result.status -eq 'quarantined'
    } else { $fingerprintEvent['quarantine_status'] = 'disabled' }
  }

  $protectEvent = $null
  $encryptFor = @(@($fingerprintEvent) + @($ruleEvents) | Where-Object { $_ -and $_.yara_rule_id -notin $script:RabbitDlpDetectOnlyRules })
  if ($channel -and -not $quarantined -and $encryptFor.Count -gt 0) {
    $result = Protect-RabbitDlpFile -Path $fullPath -Sha256 $fileHash -Channel $channel
    if ($result.status -ne 'encrypted') {
      # Still being copied or open in an application: the caller retries. Nothing is reported until
      # the attempts run out, and then only once.
      if ($result.code -eq 'FILE_VANISHED') { $script:LastScanOutcome = 'vanished' }
      elseif ($result.code -in $script:RabbitDlpRetryCodes) { $script:LastScanOutcome = 'retry' }
      else { $script:LastScanOutcome = 'failed' }
      if ($script:LastScanOutcome -eq 'retry' -and -not $LastAttempt) { return }
    }
    if ($result.status -eq 'encrypted' -or -not $AlreadyReported) {
      $ruleIds = @($encryptFor | ForEach-Object { $_.yara_rule_id })
      $protectEvent = @{
        integration = 'b89_ferrispector'
        event_type = 'file_protection'
        endpoint = $env:COMPUTERNAME
        protect_status = [string]$result.status
        protect_channel = $channel
        action_code = [string]$result.code
        yara_rule_id = $ruleIds[0]
        matched_rule_ids = $ruleIds -join ','
        file_sha256 = $fileHash
        protected_sha256 = [string]$result.protected_sha256
        file_extension = $item.Extension.ToLowerInvariant()
        file_size_bytes = [long]$item.Length
        policy_sha256 = $script:PolicyHash
      }
    }
  }
  if ($protectEvent) { Write-FerrispectorEvent $protectEvent }
  if ($AlreadyReported) { return }
  if ($channel -and $script:RabbitDlpOpaqueCode -and -not $protectEvent -and -not $quarantined) {
    Write-FerrispectorEvent @{
      integration = 'b89_ferrispector'
      event_type = 'egress_unreadable'
      endpoint = $env:COMPUTERNAME
      protect_channel = $channel
      action_code = $script:RabbitDlpOpaqueCode
      file_sha256 = $fileHash
      file_extension = $item.Extension.ToLowerInvariant()
      file_size_bytes = [long]$item.Length
      policy_sha256 = $script:PolicyHash
    }
  }
  if ($fingerprintEvent) { Write-FerrispectorEvent $fingerprintEvent }
  foreach ($event in $ruleEvents) { Write-FerrispectorEvent $event }
}

# Files that could not be encrypted yet (copy in progress, open in Word). Every 2 s for a minute,
# then the SOC is told once, then every minute for 8 hours.
$script:ProtectRetryAlertAt = 30
$script:ProtectRetryMax = 510

function Invoke-FerrispectorFileEvent {
  param([Parameter(Mandatory = $true)][string] $Path)
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { $script:ProtectRetries.Remove($Path); return }
  $inScope = [bool](Get-RabbitDlpProtectChannel -Path $Path)
  $retry = $script:ProtectRetries[$Path]
  $attempt = if ($retry) { $retry.attempt + 1 } else { 1 }
  $signature = $null
  try {
    $item = Get-Item -LiteralPath $Path -Force
    $signature = "$($item.Length):$($item.LastWriteTimeUtc.Ticks)"
    # A full pass caches files without encrypting them: in scope, only an earlier event counts.
    $seen = if ($inScope) { $script:EventScanned[$Path] } else { $script:LastScanned[$Path] }
    if (-not $retry -and $seen -eq $signature) { return }
    Invoke-FerrispectorScan -Path $Path -Protect:$inScope -LastAttempt:($attempt -ge $script:ProtectRetryAlertAt) `
      -AlreadyReported:($attempt -gt $script:ProtectRetryAlertAt)
    $outcome = $script:LastScanOutcome
  }
  catch {
    # In scope, an unreadable file is usually one still being copied: try again before reporting.
    $outcome = if ($inScope) { 'retry' } else { 'failed' }
    if (-not $inScope -or $attempt -eq $script:ProtectRetryAlertAt) {
      Write-FerrispectorEvent @{
        integration = 'b89_ferrispector'
        event_type = 'scan_error'
        file_sha256 = ''
        error_code = 'FILE_SCAN_FAILED'
      }
    }
  }
  # policy_not_ready: the console policy has not arrived yet; the file must still be reviewed.
  if ($inScope -and $outcome -in @('retry', 'policy_not_ready') -and $attempt -lt $script:ProtectRetryMax) {
    if ($outcome -eq 'policy_not_ready') { $attempt = 1 }
    $wait = if ($attempt -lt $script:ProtectRetryAlertAt) { 2 } else { 60 }
    $script:ProtectRetries[$Path] = @{ attempt = $attempt; due = [DateTime]::UtcNow.AddSeconds($wait) }
    return
  }
  $script:ProtectRetries.Remove($Path)
  if ($outcome -eq 'failed' -and -not $signature) { return }
  $script:LastScanned[$Path] = $signature
  if ($inScope) { $script:EventScanned[$Path] = $signature }
}

function Invoke-FerrispectorRetries {
  foreach ($path in @($script:ProtectRetries.Keys | Where-Object { $script:ProtectRetries[$_].due -le [DateTime]::UtcNow })) {
    Invoke-FerrispectorFileEvent -Path $path
  }
}

function Set-FerrispectorPolicyState {
  param(
    # AllowEmptyCollection: the default policy has no fingerprints (and may have no content rules).
    # Without it PowerShell refused to bind the empty array, every sync threw, the endpoint never
    # acknowledged and RemotePolicyReady stayed false, so no file was ever scanned.
    [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]] $EnabledRuleIds,
    [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]] $Fingerprints,
    [Parameter(Mandatory = $true)][bool] $QuarantineExactFingerprints,
    [Parameter(Mandatory = $true)]$UsbControl,
    [Parameter(Mandatory = $true)][int] $Revision,
    [Parameter(Mandatory = $true)][string] $Version
  )
  # Must match DLP_RULE_IDS in the API. An advanced rule enabled in the console used to be
  # rejected here, so Windows endpoints never acknowledged and stayed "updating" forever.
  $knownRules = @(
    'B89_CRED_PRIVATE_KEY_PEM', 'B89_CRED_GITHUB_TOKEN', 'B89_CRED_SLACK_TOKEN',
    'B89_CRED_GOOGLE_API_KEY', 'B89_CRED_AZURE_STORAGE_KEY', 'B89_CRED_OPENAI_API_KEY',
    'B89_CRED_AWS_ACCESS_KEY_PAIR', 'B89_SECRET_DATABASE_CONNECTION',
    'B89_SECRET_CREDENTIAL_ASSIGNMENT', 'B89_PII_PERU_DNI_CONTEXTUAL',
    'B89_PII_PERU_RUC_CONTEXTUAL', 'B89_PII_EIGHT_DIGITS', 'B89_SECRET_SHORT_PASSWORD'
  )
  if ($EnabledRuleIds.Count -gt $knownRules.Count -or @($EnabledRuleIds | Where-Object { $_ -notin $knownRules }).Count -gt 0) {
    throw 'The DLP policy contains an unsupported rule ID.'
  }
  if ($Fingerprints.Count -gt 100000 -or @($Fingerprints | Where-Object { $_ -notmatch '^[0-9a-fA-F]{64}$' }).Count -gt 0) {
    throw 'The DLP policy fingerprint catalog is invalid or too large.'
  }
  $script:EnabledRuleIds = @{}
  foreach ($ruleId in $EnabledRuleIds) { $script:EnabledRuleIds[[string]$ruleId] = $true }
  $script:FingerprintSet = @{}
  foreach ($hash in $Fingerprints) { $script:FingerprintSet[[string]$hash.ToLowerInvariant()] = $true }
  $script:QuarantineExactFingerprints = $QuarantineExactFingerprints
  $script:UsbControlPolicy = $UsbControl
  $script:PolicyRevision = $Revision
  $script:PolicyVersion = $Version
  $canonical = @($script:RulesHash, $script:PolicyVersion, ($EnabledRuleIds | Sort-Object), ($Fingerprints | Sort-Object)) -join "`n"
  $sha = [Security.Cryptography.SHA256]::Create()
  try { $script:PolicyHash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical))).Replace('-', '')).ToLowerInvariant() }
  finally { $sha.Dispose() }
}

function Update-FerrispectorProtection {
  # Applies the local and console encryption settings. Runs on every policy change and each minute,
  # so a OneDrive folder that appears later (new user, first sync) is also covered.
  $settings = Get-RabbitDlpProtectionConfig -Config $script:FerrispectorConfig -ConsolePolicy $script:ConsoleProtection `
    -PinPath (Join-Path $script:DataRoot 'protect-recipient.txt')
  $key = @($settings.protect_mode, $settings.protect_recipient, $settings.recipient_mismatch) + @($settings.egress_roots) -join "`n"
  if ($key -cne $script:ProtectionKey) {
    $removable = if ($script:Protection) { $script:Protection.removable } else { @{} }
    Initialize-RabbitDlpProtection -Config $settings -ToolPath (Join-Path $PSScriptRoot 'bin\rabbitdlp-protect.exe')
    $script:Protection.removable = $removable
    $script:ProtectionKey = $key
    $code = if ($script:Protection.code) { $script:Protection.code } elseif ($settings.recipient_mismatch) { 'RECIPIENT_PIN_MISMATCH' } else { $null }
    $script:ProtectionStatus = if ($code) { @{ status = 'error'; code = $code } }
      elseif ($script:Protection.ready) { @{ status = 'active'; code = $null } }
      else { @{ status = 'disabled'; code = $null } }
    if ($code -and $Mode -eq 'Watch') {
      Write-FerrispectorEvent @{
        integration = 'b89_ferrispector'; event_type = 'protection_unavailable'
        endpoint = $env:COMPUTERNAME; error_code = $code
      }
    }
    if ($Mode -ne 'Watch') { return }
    $roots = @($script:FerrispectorConfig.watch_roots)
    if ($script:Protection.ready) { $roots += @($settings.egress_roots) }
    $script:WatchRoots = @($roots | ForEach-Object { [IO.Path]::GetFullPath([string]$_) } | Select-Object -Unique)
    # A folder removed from the policy stops being watched at once.
    foreach ($root in @($script:AttachedRoots.Keys | Where-Object { $_ -notin $script:WatchRoots })) {
      $script:AttachedRoots[$root].Dispose()
      $script:AttachedRoots.Remove($root)
    }
    if (-not $script:Protection.ready) {
      foreach ($root in @($removable.Keys)) { Disconnect-FerrispectorRemovable -Root $root }
    }
    elseif ($script:LoopReady) {
      Connect-FerrispectorWatchers
      foreach ($drive in [IO.DriveInfo]::GetDrives()) {
        if (-not $removable.ContainsKey($drive.Name.ToUpperInvariant())) { Connect-FerrispectorRemovable -DriveName $drive.Name }
      }
    }
  }
}

function Sync-FerrispectorPolicy {
  if (-not $script:ControlPlaneUrl -or -not $script:AgentToken) { return }
  $script:LastPolicyAttemptAt = [DateTime]::UtcNow
  try {
    $headers = @{ Authorization = "Bearer $script:AgentToken" }
    if ($script:AgentVersion) { $headers['X-RabbitDLP-Agent-Version'] = $script:AgentVersion }
    if ($script:AgentPlatform) { $headers['X-RabbitDLP-Platform'] = $script:AgentPlatform }
    $conditional = $script:RemotePolicyReady -and ([DateTime]::UtcNow - $script:LastPolicySyncAt).TotalSeconds -lt 30
    if ($conditional) { $headers['X-RabbitDLP-Policy-Revision'] = [string]$script:PolicyRevision }
    $policyUri = $script:ControlPlaneUrl.TrimEnd('/') + '/api/dlp/agent/policy'
    $policy = Invoke-RestMethod -Method Get -Uri $policyUri -Headers $headers -TimeoutSec 20
    if ($conditional -and $policy.unchanged -eq $true -and $policy.revision -eq $script:PolicyRevision) { return }
    if ($policy.policy) { $policy = $policy.policy }
    $revision = 0
    if (-not [int]::TryParse([string]$policy.revision, [ref]$revision) -or $revision -lt 0 -or
        -not ($policy.policyVersion -is [string]) -or $policy.policyVersion.Length -gt 64 -or
        -not ($policy.enabledRuleIds -is [array]) -or -not ($policy.fingerprintsSha256 -is [array]) -or
        -not ($policy.quarantineExactFingerprints -is [bool]) -or -not ($policy.usbControl.enabled -is [bool]) -or
        -not ($policy.usbControl.allowedGroups -is [array])) {
      throw 'DLP policy response has an unsupported format.'
    }
    $policyChanged = $revision -ne $script:PolicyRevision
    $extended = @($policy.extendedEnabledRuleIds | Where-Object { $null -ne $_ })
    if (@($extended | Where-Object { $_ -ne 'B89_PII_EIGHT_DIGITS' }).Count) { throw 'Unsupported extended policy rule.' }
    $detectOnly = @($policy.detectOnlyRuleIds | Where-Object { $null -ne $_ })
    if (@($detectOnly | Where-Object { $_ -notin $script:RabbitDlpDetectOnlyRules }).Count) { throw 'Unsupported detect-only policy rule.' }
    Set-FerrispectorPolicyState -EnabledRuleIds (@($policy.enabledRuleIds) + $extended + $detectOnly) -Fingerprints $policy.fingerprintsSha256 `
      -QuarantineExactFingerprints $policy.quarantineExactFingerprints -UsbControl $policy.usbControl `
      -Revision $revision -Version $policy.policyVersion
    try {
      $script:UsbControlStatus = Set-RabbitDlpUsbPolicy -Policy $script:UsbControlPolicy -DataRoot $script:DataRoot
    }
    catch {
      $failCode = if ((Get-RabbitDlpUsbEngine -Policy $script:UsbControlPolicy) -eq 'windows-local') { 'LOCAL_APPLY_FAILED' } else { 'DEFENDER_APPLY_FAILED' }
      $script:UsbControlStatus = @{ status = 'error'; code = $failCode }
    }
    # Un cambio de estado problemático se informa una vez al SIEM (regla 101121), no cada 30 s.
    $usbProblem = if ($script:UsbControlStatus.status -in @('error', 'conflict', 'unsupported')) { [string]$script:UsbControlStatus.code } else { $null }
    if ($usbProblem -and $usbProblem -ne $script:LastUsbProblemCode) {
      Write-FerrispectorEvent @{
        integration = 'b89_ferrispector'
        event_type = 'usb_policy_error'
        endpoint = $env:COMPUTERNAME
        usb_status = [string]$script:UsbControlStatus.status
        error_code = $usbProblem
      }
    }
    $script:LastUsbProblemCode = $usbProblem

    $script:ConsoleProtection = $policy.egressProtection
    Update-FerrispectorProtection

    $fingerprintBody = @('# Managed by B89 DLP policy revision ' + $script:PolicyRevision) + @($policy.fingerprintsSha256 | ForEach-Object { $_.ToLowerInvariant() })
    $fingerprintTemporary = $script:FingerprintCatalogPath + '.sync'
    [IO.File]::WriteAllLines($fingerprintTemporary, $fingerprintBody, [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $fingerprintTemporary -Destination $script:FingerprintCatalogPath -Force

    # Rescan before the ack: if the ack fails, the next sync no longer sees a revision change.
    if ($policyChanged -and $script:LastScanned -and $script:LastScanned.Count -gt 0) {
      $script:LastScanned.Clear()
      $script:PolicyRescanNeeded = $true
    }
    $script:RemotePolicyReady = $true
    if ($policyChanged -or -not (Test-Path -LiteralPath $script:PolicyCachePath)) {
      # Applied at the next start, so that a restart without network does not leave the endpoint
      # without detection or encryption until the console is reachable again.
      $cached = @{
        revision = $revision; policyVersion = $policy.policyVersion
        enabledRuleIds = @(@($policy.enabledRuleIds) + $extended + $detectOnly)
        quarantineExactFingerprints = $policy.quarantineExactFingerprints
        usbControl = $policy.usbControl; egressProtection = $policy.egressProtection
      } | ConvertTo-Json -Compress -Depth 8
      try {
        [IO.File]::WriteAllText($script:PolicyCachePath + '.sync', $cached)
        Move-Item -LiteralPath ($script:PolicyCachePath + '.sync') -Destination $script:PolicyCachePath -Force
      }
      catch { Write-FerrispectorDiagnostic -Code 'POLICY_CACHE_FAILED' -ErrorRecord $_ }
    }
    $ackUri = $script:ControlPlaneUrl.TrimEnd('/') + '/api/dlp/agent/ack'
    $ackBody = @{
      revision = $script:PolicyRevision
      policyVersion = $script:PolicyVersion
      usbControl = $script:UsbControlStatus
    }
    # Optional, backward compatible: an API that does not know it ignores it, and an invalid
    # summary is dropped by the API without blocking the policy acknowledgement.
    if ($extended.Count) { $ackBody['extendedAppliedRuleIds'] = $extended }
    if ($detectOnly.Count) { $ackBody['detectOnlyAppliedRuleIds'] = $detectOnly }
    $ackBody['egressProtection'] = $script:ProtectionStatus
    if ($script:LastScanSummary) { $ackBody['scanSummary'] = $script:LastScanSummary }
    $ackBody = $ackBody | ConvertTo-Json -Compress -Depth 6
    Invoke-RestMethod -Method Post -Uri $ackUri -Headers $headers -ContentType 'application/json' -Body $ackBody -TimeoutSec 20 | Out-Null
    $script:LastPolicySyncAt = [DateTime]::UtcNow
  }
  catch {
    Write-FerrispectorDiagnostic -Code 'DLP_POLICY_UNAVAILABLE' -ErrorRecord $_
    $status = 0
    try { $status = [int]$_.Exception.Response.StatusCode } catch { }
    if ($status -ne 404) {
      Write-FerrispectorEvent @{
        integration = 'b89_ferrispector'
        event_type = 'policy_sync_error'
        error_code = 'DLP_POLICY_UNAVAILABLE'
      }
    }
  }
}

function Invoke-FerrispectorReconciliation {
  # A full pass over the approved roots is one scan cycle for the summary (rules 101123-101124).
  # Event-driven scans between passes keep producing their own match/scan_error events.
  $trigger = 'periodic'
  if ($script:ScanCycles -eq 0) { $trigger = 'startup' }
  elseif ($script:NextScanTrigger) { $trigger = $script:NextScanTrigger }
  elseif ($script:PolicyRescanNeeded) { $trigger = 'policy-change' }
  $script:NextScanTrigger = $null
  $script:ScanCycles++
  $scan = New-FerrispectorScan -Trigger $trigger
  foreach ($root in $script:WatchRoots) {
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { $scan.roots_inaccessible++; continue }
    $listErrors = $null
    Get-ChildItem -LiteralPath $root -File -Force -Recurse -ErrorAction SilentlyContinue -ErrorVariable listErrors | ForEach-Object {
      # Reconciliation is synchronous. Keep the control-plane heartbeat alive between files so
      # a large initial scan does not make a healthy Windows endpoint look disconnected.
      if ($script:ControlPlaneUrl -and ([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge $script:PolicyPollSeconds) {
        Sync-FerrispectorPolicy
      }
      if (($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { Add-FerrispectorScanOutcome $scan 'reparse_point'; return }
      $path = $_.FullName
      $signature = "$($_.Length):$($_.LastWriteTimeUtc.Ticks)"
      if ($script:LastScanned[$path] -eq $signature) { Add-FerrispectorScanOutcome $scan 'cache_hit'; return }
      try {
        Invoke-FerrispectorScan -Path $path
        Add-FerrispectorScanOutcome $scan $script:LastScanOutcome
        $script:LastScanned[$path] = $signature
        if ($script:ControlPlaneUrl -and ([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge $script:PolicyPollSeconds) {
          Sync-FerrispectorPolicy
        }
      }
      catch {
        Add-FerrispectorScanOutcome $scan 'failed'
        Write-FerrispectorEvent @{
          integration = 'b89_ferrispector'
          event_type = 'scan_error'
          file_sha256 = ''
          error_code = 'FILE_SCAN_FAILED'
        }
      }
    }
    # Unreadable subfolders surface as listing errors: count them, never log their names.
    if ($listErrors) { $scan.directories_inaccessible += @($listErrors).Count }
  }
  Complete-FerrispectorScan -Scan $scan
}

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { throw 'Ferrispector configuration is missing.' }
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json -ErrorAction Stop
$script:FerrispectorConfig = $config
$script:ScanCycles = 0
$script:NextScanTrigger = $null
$script:LastScanSummary = $null
$script:LastSummaryStatus = ''
$script:LastSummaryEmittedAt = [DateTime]::MinValue
if ($config.schema_version -ne 2) { throw 'Ferrispector config v1 uses a reusable enrollment secret. Re-run the installer with a fresh enrollment token.' }
$script:YaraPath = Join-Path $PSScriptRoot 'bin\yr.exe'
# Version and platform of the installed package, declared to the console on every request so it
# can show which release each endpoint runs. Best effort: a missing or odd manifest never stops DLP.
$script:AgentVersion = ''
$script:AgentPlatform = ''
try {
  $installedManifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'manifest.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
  if ([string]$installedManifest.productVersion -match '^\d{1,4}\.\d{1,4}\.\d{1,4}(-[0-9A-Za-z.-]{1,32})?$') { $script:AgentVersion = [string]$installedManifest.productVersion }
  if ([string]$installedManifest.platform -match '^(windows|macos|linux)-(x64|arm64)$') { $script:AgentPlatform = [string]$installedManifest.platform }
} catch { }
$script:RulesPath = [IO.Path]::GetFullPath([string]$config.rules_path)
$script:EventPath = [IO.Path]::GetFullPath([string]$config.events_path)
$script:FingerprintCatalogPath = [IO.Path]::GetFullPath([string]$config.fingerprints_path)
$script:DataRoot = Split-Path -Parent ([IO.Path]::GetFullPath($ConfigPath))
$script:RulesHash = (Get-FileHash -LiteralPath $script:RulesPath -Algorithm SHA256).Hash.ToLowerInvariant()
$script:ControlPlaneUrl = [string]$config.control_plane_url
$script:AgentToken = [string]$config.agent_credential
$script:LastPolicySyncAt = [DateTime]::MinValue
$script:PolicyPollSeconds = 5
$script:LastPolicyAttemptAt = [DateTime]::MinValue
$script:RemotePolicyReady = -not [bool]$script:ControlPlaneUrl
$script:QuarantineExactFingerprints = $false
$script:UsbControlPolicy = @{ enabled = $false; supportedPlanConfirmed = $false; allowedGroups = @() }
$script:UsbControlStatus = @{ status = 'disabled'; code = 'POLICY_DISABLED' }
if (-not (Test-Path -LiteralPath $script:YaraPath -PathType Leaf)) { throw 'YARA-X engine is missing.' }
if (-not (Test-Path -LiteralPath $script:RulesPath -PathType Leaf)) { throw 'YARA DLP policy file is missing.' }
$script:PolicyHash = (Get-FileHash -LiteralPath $script:RulesPath -Algorithm SHA256).Hash.ToLowerInvariant()
$script:EnabledRuleIds = @{
  'B89_CRED_PRIVATE_KEY_PEM' = $true
  'B89_CRED_GITHUB_TOKEN' = $true
  'B89_CRED_SLACK_TOKEN' = $true
  'B89_CRED_GOOGLE_API_KEY' = $true
  'B89_CRED_AZURE_STORAGE_KEY' = $true
  'B89_CRED_OPENAI_API_KEY' = $true
}
$script:FingerprintSet = @{}
foreach ($line in (Get-Content -LiteralPath $script:FingerprintCatalogPath -ErrorAction Stop)) {
  $fingerprint = $line.Trim()
  if (-not $fingerprint -or $fingerprint.StartsWith('#')) { continue }
  if ($fingerprint -notmatch '^[0-9a-fA-F]{64}$') { throw 'The local fingerprint catalog contains an invalid SHA-256 value.' }
  $script:FingerprintSet[$fingerprint.ToLowerInvariant()] = $true
}
if (-not $script:ControlPlaneUrl) {
  Set-FerrispectorPolicyState -EnabledRuleIds @($script:EnabledRuleIds.Keys) `
    -Fingerprints @($script:FingerprintSet.Keys) -QuarantineExactFingerprints $false `
    -UsbControl $script:UsbControlPolicy -Revision 0 -Version '1.0.0'
}
New-Item -ItemType Directory -Path (Split-Path -Parent $script:EventPath) -Force | Out-Null

$script:ConsoleProtection = $null
$script:PolicyCachePath = Join-Path $script:DataRoot 'policy-cache.json'
if ($Mode -eq 'Watch' -and $script:ControlPlaneUrl -and (Test-Path -LiteralPath $script:PolicyCachePath -PathType Leaf)) {
  # Last policy received from the console. A damaged file is ignored: the next sync replaces it.
  try {
    $cached = [IO.File]::ReadAllText($script:PolicyCachePath) | ConvertFrom-Json -ErrorAction Stop
    Set-FerrispectorPolicyState -EnabledRuleIds @($cached.enabledRuleIds) -Fingerprints @($script:FingerprintSet.Keys) `
      -QuarantineExactFingerprints $cached.quarantineExactFingerprints -UsbControl $cached.usbControl `
      -Revision $cached.revision -Version $cached.policyVersion
    $script:ConsoleProtection = $cached.egressProtection
    $script:RemotePolicyReady = $true
  }
  catch { }
}
$script:ProtectionKey = $null
$script:Protection = $null
$script:LoopReady = $false
$script:AttachedRoots = @{}
Update-FerrispectorProtection
# Text left behind by a previous run that was stopped in the middle of a scan.
Get-ChildItem -LiteralPath (Join-Path $script:DataRoot 'extract') -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

# Check: the same start-up validation as Watch (config, engine, rules, catalog, event folder)
# without watching. The installer and the diagnostic run it to report the real error instead of
# a bare scheduled-task result.
if ($Mode -eq 'Check') {
  $missingRoots = @($config.watch_roots | Where-Object { -not (Test-Path -LiteralPath ([string]$_) -PathType Container) })
  if (@($config.watch_roots).Count -eq 0) { throw 'At least one explicitly approved watch root is required.' }
  & $script:YaraPath --version *> $null
  if ($LASTEXITCODE -ne 0) { throw "The YARA-X engine did not run (exit code $LASTEXITCODE)." }
  if ($script:Protection.code) { throw "RabbitDLP file encryption is enabled but not usable ($($script:Protection.code))." }
  Write-Output ('RABBITDLP_CHECK_OK roots_missing={0}' -f $missingRoots.Count)
  exit 0
}

if ($Mode -eq 'Scan') {
  if (-not $ScanPath) { throw 'ScanPath is required in Scan mode.' }
  Invoke-FerrispectorScan -Path $ScanPath
  exit 0
}

if (@($config.watch_roots).Count -eq 0) { throw 'At least one explicitly approved watch root is required.' }
$script:LastScanned = @{}
$script:EventScanned = @{}
$script:ProtectRetries = @{}
$script:ReconcileSentinel = '__B89_FERRISPECTOR_RECONCILE__'
$reconcileMinutes = 60
if ($config.reconcile_interval_minutes -is [int] -and $config.reconcile_interval_minutes -ge 5 -and $config.reconcile_interval_minutes -le 1440) {
  $reconcileMinutes = [int]$config.reconcile_interval_minutes
}
# Unbounded: the event actions run on this same thread, so a full queue would block the agent forever.
$script:Pending = [System.Collections.Concurrent.BlockingCollection[string]]::new()
$script:Watchers = [Collections.Generic.List[IO.FileSystemWatcher]]::new()
$script:Subscriptions = [Collections.Generic.List[object]]::new()
$script:RootWarnedAt = @{}
$script:HeartbeatPinger = $null
$script:UsbSentinel = '__B89_FERRISPECTOR_USB__'
$script:UsbErrorSentinel = '__B89_FERRISPECTOR_USBERR__'
$script:PolicyRescanNeeded = $false
$script:LastUsbProblemCode = $null

function Connect-FerrispectorWatchers {
  # A missing root (an unplugged drive, a OneDrive folder not yet available at boot, a typo) used
  # to throw before the first heartbeat, so the endpoint looked "offline" while nothing was wrong
  # with the network. Now the agent stays connected, reports the gap and retries every minute.
  foreach ($root in $script:WatchRoots) {
    if ($script:AttachedRoots.ContainsKey($root)) { continue }
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
      $warnedAt = $script:RootWarnedAt[$root]
      if (-not $warnedAt -or ([DateTime]::UtcNow - $warnedAt).TotalMinutes -ge 60) {
        Write-FerrispectorEvent @{
          integration = 'b89_ferrispector'
          event_type = 'watch_root_unavailable'
          endpoint = $env:COMPUTERNAME
          error_code = 'WATCH_ROOT_MISSING'
        }
        $script:RootWarnedAt[$root] = [DateTime]::UtcNow
      }
      continue
    }
    try {
      $watcher = [IO.FileSystemWatcher]::new($root)
      $watcher.IncludeSubdirectories = [bool]$config.include_subdirectories
      $watcher.NotifyFilter = [IO.NotifyFilters]::FileName -bor [IO.NotifyFilters]::LastWrite -bor [IO.NotifyFilters]::Size
      $watcher.InternalBufferSize = 65536
      foreach ($eventName in @('Created', 'Changed', 'Renamed')) {
        $identifier = 'Ferrispector-' + [guid]::NewGuid().ToString('N')
        $subscription = Register-ObjectEvent -InputObject $watcher -EventName $eventName -SourceIdentifier $identifier -MessageData $script:Pending -Action {
          $eventPath = $Event.SourceEventArgs.FullPath
          try { $Event.MessageData.Add($eventPath, [Threading.CancellationToken]::None) } catch { }
        }
        $script:Subscriptions.Add($subscription)
      }
      $identifier = 'Ferrispector-' + [guid]::NewGuid().ToString('N')
      $subscription = Register-ObjectEvent -InputObject $watcher -EventName Error -SourceIdentifier $identifier -MessageData $script:Pending -Action {
        try { $Event.MessageData.Add('__B89_FERRISPECTOR_RECONCILE__', [Threading.CancellationToken]::None) } catch { }
      }
      $script:Subscriptions.Add($subscription)
      $script:Watchers.Add($watcher)
      $watcher.EnableRaisingEvents = $true
      $script:AttachedRoots[$root] = $watcher
      $script:RootWarnedAt.Remove($root)
      # A root that appears late still gets its first full pass.
      $script:PolicyRescanNeeded = $true
    }
    catch {
      Write-FerrispectorEvent @{
        integration = 'b89_ferrispector'
        event_type = 'watch_root_unavailable'
        endpoint = $env:COMPUTERNAME
        error_code = 'WATCH_ROOT_ATTACH_FAILED'
      }
    }
  }
}

function Disconnect-FerrispectorRemovable {
  param([Parameter(Mandatory = $true)][string] $Root)
  $entry = $script:Protection.removable[$Root]
  if (-not $entry) { return }
  $script:Protection.removable.Remove($Root)
  foreach ($identifier in $entry.identifiers) { Unregister-Event -SourceIdentifier $identifier -ErrorAction SilentlyContinue }
  $entry.watcher.Dispose()
}

function Connect-FerrispectorRemovable {
  # Watches a whole USB volume. Files already on it are left alone: they did not leave this host now.
  param([Parameter(Mandatory = $true)][string] $DriveName)
  $letter = $DriveName.Trim().TrimEnd('\').TrimEnd(':').ToUpperInvariant()
  if (-not $script:Protection.ready -or $letter -notmatch '^[A-Z]$' -or -not (Test-RabbitDlpRemovableDrive -Letter $letter)) { return }
  $root = $letter + ':\'
  Disconnect-FerrispectorRemovable -Root $root
  try {
    $attachedAt = [DateTime]::UtcNow
    $watcher = [IO.FileSystemWatcher]::new($root)
    $watcher.IncludeSubdirectories = $true
    $watcher.InternalBufferSize = 65536
    $watcher.NotifyFilter = [IO.NotifyFilters]::FileName -bor [IO.NotifyFilters]::LastWrite -bor [IO.NotifyFilters]::Size
    $identifiers = @()
    foreach ($eventName in @('Created', 'Changed', 'Renamed')) {
      $identifier = 'Ferrispector-' + [guid]::NewGuid().ToString('N')
      $null = Register-ObjectEvent -InputObject $watcher -EventName $eventName -SourceIdentifier $identifier -MessageData $script:Pending -Action {
        try { $Event.MessageData.Add($Event.SourceEventArgs.FullPath, [Threading.CancellationToken]::None) } catch { }
      }
      $identifiers += $identifier
    }
    $identifier = 'Ferrispector-' + [guid]::NewGuid().ToString('N')
    $null = Register-ObjectEvent -InputObject $watcher -EventName Error -SourceIdentifier $identifier -MessageData $script:Pending -Action {
      try { $Event.MessageData.Add('__B89_FERRISPECTOR_USBERR__' + $Event.Sender.Path, [Threading.CancellationToken]::None) } catch { }
    }
    $identifiers += $identifier
    $watcher.EnableRaisingEvents = $true
    $script:Protection.removable[$root] = @{ watcher = $watcher; identifiers = $identifiers; attached_at = $attachedAt }
  }
  catch {
    Write-FerrispectorEvent @{
      integration = 'b89_ferrispector'; event_type = 'protection_unavailable'
      endpoint = $env:COMPUTERNAME; error_code = 'REMOVABLE_WATCH_FAILED'
    }
  }
}

function Resolve-FerrispectorRemovableError {
  # The drive was unplugged, or so many files arrived that events were lost. In the second case the
  # creation time tells which files were copied in this session.
  param([Parameter(Mandatory = $true)][string] $Root)
  $entry = $script:Protection.removable[$Root]
  if (-not $entry) { return }
  if (-not (Test-Path -LiteralPath $Root)) { Disconnect-FerrispectorRemovable -Root $Root; return }
  Connect-FerrispectorRemovable -DriveName $Root
  if ($script:Protection.removable[$Root]) { $script:Protection.removable[$Root].attached_at = $entry.attached_at }
  Get-ChildItem -LiteralPath $Root -File -Force -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.CreationTimeUtc -ge $entry.attached_at.AddSeconds(-2) } |
    ForEach-Object { Invoke-FerrispectorFileEvent -Path $_.FullName }
}

function Invoke-FerrispectorUsbArrival {
  # Watch first: the file may be copied while Windows is still describing the device.
  param([Parameter(Mandatory = $true)][string] $DriveName)
  try { Connect-FerrispectorRemovable -DriveName $DriveName } catch { }
  try { Write-FerrispectorUsbEvent -DriveName $DriveName } catch { }
}

function Get-FerrispectorUsbPolicyLabel {
  $policy = $script:UsbControlPolicy
  if (-not $policy -or -not $policy.enabled) { return 'allowed' }
  if ((Get-RabbitDlpUsbEngine -Policy $policy) -eq 'windows-local') {
    if ([string]$policy.access -eq 'block') { return 'block' }
    return 'read-only'
  }
  return 'identity'
}

function Write-FerrispectorUsbEvent {
  param([Parameter(Mandatory = $true)][string] $DriveName)
  $letter = $DriveName.Trim().TrimEnd('\').TrimEnd(':')
  if ($letter -notmatch '^[A-Za-z]$') { return }
  $disk = $null
  try { $disk = Get-Partition -DriveLetter $letter -ErrorAction Stop | Get-Disk -ErrorAction Stop | Select-Object -First 1 } catch { }
  $logical = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$($letter):'" -ErrorAction SilentlyContinue
  $busType = if ($disk) { [string]$disk.BusType } else { '' }
  $removable = $logical -and [int]$logical.DriveType -eq 2
  # Only removable media: an internal disk or a mapped network drive is not a USB connection.
  if ($busType -ne 'USB' -and -not $removable) { return }
  $serial = if ($disk -and $disk.SerialNumber) { ([string]$disk.SerialNumber).Trim() } else { '' }
  $model = if ($disk -and $disk.FriendlyName) { ([string]$disk.FriendlyName).Trim() } else { '' }
  $size = if ($disk) { [long]$disk.Size } elseif ($logical) { [long]$logical.Size } else { [long]0 }
  Write-FerrispectorEvent @{
    integration = 'b89_ferrispector'
    event_type = 'usb_storage_connected'
    endpoint = $env:COMPUTERNAME
    device_model = $model.Substring(0, [Math]::Min(128, $model.Length))
    device_serial = $serial.Substring(0, [Math]::Min(128, $serial.Length))
    device_bus = if ($busType) { $busType } else { 'Removable' }
    device_size_bytes = $size
    usb_policy = Get-FerrispectorUsbPolicyLabel
    usb_policy_status = [string]$script:UsbControlStatus.status
  }
}

try {
  # Heartbeat first: whatever happens with folders or USB monitoring, the console must know the
  # agent is alive and reachable.
  if ($script:ControlPlaneUrl -and $script:AgentToken) {
    $script:HeartbeatPinger = [B89FerrispectorHeartbeat]::new(
      $script:ControlPlaneUrl, $script:AgentToken, $script:EventPath, $script:AgentVersion, $script:AgentPlatform
    )
  }

  Connect-FerrispectorWatchers
  $lastWatcherAttempt = [DateTime]::UtcNow
  # Removable-storage arrivals (WMI EventType 2). Best effort: a WMI failure must not stop DLP.
  try {
    $usbSubscription = Register-CimIndicationEvent -Query 'SELECT * FROM Win32_VolumeChangeEvent WHERE EventType = 2' `
      -SourceIdentifier ('Ferrispector-usb-' + [guid]::NewGuid().ToString('N')) -MessageData $script:Pending -Action {
        $drive = [string]$Event.SourceEventArgs.NewEvent.DriveName
        try { $Event.MessageData.Add('__B89_FERRISPECTOR_USB__' + $drive, [Threading.CancellationToken]::None) } catch { }
      }
    $script:Subscriptions.Add($usbSubscription)
  }
  catch { }
  $script:LoopReady = $true
  if ($script:Protection.ready) {
    foreach ($drive in [IO.DriveInfo]::GetDrives()) { Connect-FerrispectorRemovable -DriveName $drive.Name }
  }

  # Scan the approved roots once at startup and reconcile periodically so an event missed
  # during a buffer overflow or restart is found on the next pass.
  Sync-FerrispectorPolicy
  Invoke-FerrispectorReconciliation
  $lastReconciliation = [DateTime]::UtcNow
  $script:PolicyRescanNeeded = $false
  $lastProtectionCheck = [DateTime]::UtcNow
  while ($true) {
    Invoke-FerrispectorRetries
    if (([DateTime]::UtcNow - $lastProtectionCheck).TotalSeconds -ge 60) {
      Update-FerrispectorProtection
      $lastProtectionCheck = [DateTime]::UtcNow
    }
    $path = $null
    if (-not $script:Pending.TryTake([ref]$path, 1000)) {
      if (([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge $script:PolicyPollSeconds) { Sync-FerrispectorPolicy }
      if ($script:AttachedRoots.Count -lt $script:WatchRoots.Count -and
          ([DateTime]::UtcNow - $lastWatcherAttempt).TotalSeconds -ge 60) {
        Connect-FerrispectorWatchers
        $lastWatcherAttempt = [DateTime]::UtcNow
      }
      if ($script:PolicyRescanNeeded) {
        Invoke-FerrispectorReconciliation
        $script:PolicyRescanNeeded = $false
        $lastReconciliation = [DateTime]::UtcNow
      }
      if (([DateTime]::UtcNow - $lastReconciliation).TotalMinutes -ge $reconcileMinutes) {
        Invoke-FerrispectorReconciliation
        $lastReconciliation = [DateTime]::UtcNow
      }
      continue
    }
    if ($path.StartsWith($script:UsbSentinel)) { Invoke-FerrispectorUsbArrival -DriveName $path.Substring($script:UsbSentinel.Length); continue }
    if ($path.StartsWith($script:UsbErrorSentinel)) { Resolve-FerrispectorRemovableError -Root $path.Substring($script:UsbErrorSentinel.Length); continue }
    if ($path -eq $script:ReconcileSentinel) {
      Write-FerrispectorEvent @{
        integration = 'b89_ferrispector'
        event_type = 'watcher_resync'
        error_code = 'WATCHER_BUFFER_OVERFLOW'
      }
      $script:NextScanTrigger = 'watcher-resync'
      Invoke-FerrispectorReconciliation
      $lastReconciliation = [DateTime]::UtcNow
      continue
    }
    if (([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge $script:PolicyPollSeconds) { Sync-FerrispectorPolicy }
    Start-Sleep -Milliseconds 800
    # Every file of a burst is reviewed. Keeping only the last path left the other files of a
    # multi-file copy unscanned until the hourly pass.
    $burst = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::OrdinalIgnoreCase)
    $burst[$path] = $true
    $resync = $false
    $nextPath = ''
    while ($burst.Count -lt 1000 -and $script:Pending.TryTake([ref]$nextPath, 50)) {
      if ($nextPath.StartsWith($script:UsbSentinel)) { Invoke-FerrispectorUsbArrival -DriveName $nextPath.Substring($script:UsbSentinel.Length) }
      elseif ($nextPath.StartsWith($script:UsbErrorSentinel)) { Resolve-FerrispectorRemovableError -Root $nextPath.Substring($script:UsbErrorSentinel.Length) }
      elseif ($nextPath -eq $script:ReconcileSentinel) { $resync = $true }
      else { $burst[$nextPath] = $true }
      $nextPath = ''
    }
    foreach ($burstPath in @($burst.Keys)) {
      if (([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge $script:PolicyPollSeconds) { Sync-FerrispectorPolicy }
      Invoke-FerrispectorFileEvent -Path $burstPath
    }
    if ($resync) { $null = $script:Pending.TryAdd($script:ReconcileSentinel) }
  }
}
finally {
  if ($script:HeartbeatPinger) { $script:HeartbeatPinger.Dispose() }
  foreach ($watcher in $script:Watchers) { $watcher.EnableRaisingEvents = $false; $watcher.Dispose() }
  foreach ($subscription in $script:Subscriptions) { Unregister-Event -SourceIdentifier $subscription.Name -ErrorAction SilentlyContinue }
  foreach ($root in @($script:Protection.removable.Keys)) { Disconnect-FerrispectorRemovable -Root $root }
  $script:Pending.Dispose()
}
