[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('Watch', 'Scan')]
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
    private readonly Timer timer;
    private int active;
    private int disposed;

    public B89FerrispectorHeartbeat(string controlPlaneUrl, string agentToken, string outputPath)
    {
        url = controlPlaneUrl.TrimEnd('/') + "/api/dlp/agent/heartbeat";
        token = agentToken;
        eventPath = outputPath;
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
  [B89FerrispectorHeartbeat]::AppendEvent($script:EventPath, $line)
}

function Invoke-FerrispectorScan {
  param([Parameter(Mandatory = $true)][string] $Path)
  $fullPath = [IO.Path]::GetFullPath($Path)
  if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { return }
  if ($script:ControlPlaneUrl -and -not $script:RemotePolicyReady) { return }
  $item = Get-Item -LiteralPath $fullPath -Force
  if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return }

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
  # yr 1.x: --compiled-rules is a flag and RULES_PATH is variadic, so all options go before the two
  # positionals. The old order failed every scan with "unexpected argument" (YARA_X_SCAN_FAILED).
  $output = @(& $script:YaraPath scan --compiled-rules --output-format=ndjson -m -g $script:RulesPath $fullPath 2>$null)
  $exitCode = $LASTEXITCODE
  if ($exitCode -ne 0) {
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

  if ($fingerprintEvent) {
    if ($script:QuarantineExactFingerprints) {
      $result = Move-RabbitDlpFileToQuarantine -Path $fullPath -Sha256 $fileHash -DataRoot $script:DataRoot
      $fingerprintEvent['quarantine_status'] = $result.status
      if ($result.id) { $fingerprintEvent['quarantine_id'] = $result.id }
      $fingerprintEvent['action_code'] = $result.code
    } else { $fingerprintEvent['quarantine_status'] = 'disabled' }
    Write-FerrispectorEvent $fingerprintEvent
  }
  foreach ($event in $ruleEvents) { Write-FerrispectorEvent $event }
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
    'B89_PII_PERU_RUC_CONTEXTUAL'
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

function Sync-FerrispectorPolicy {
  if (-not $script:ControlPlaneUrl -or -not $script:AgentToken) { return }
  $script:LastPolicyAttemptAt = [DateTime]::UtcNow
  try {
    $headers = @{ Authorization = "Bearer $script:AgentToken" }
    $policyUri = $script:ControlPlaneUrl.TrimEnd('/') + '/api/dlp/agent/policy'
    $policy = Invoke-RestMethod -Method Get -Uri $policyUri -Headers $headers -TimeoutSec 20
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
    Set-FerrispectorPolicyState -EnabledRuleIds $policy.enabledRuleIds -Fingerprints $policy.fingerprintsSha256 `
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
    $ackUri = $script:ControlPlaneUrl.TrimEnd('/') + '/api/dlp/agent/ack'
    $ackBody = @{
      revision = $script:PolicyRevision
      policyVersion = $script:PolicyVersion
      usbControl = $script:UsbControlStatus
    } | ConvertTo-Json -Compress
    Invoke-RestMethod -Method Post -Uri $ackUri -Headers $headers -ContentType 'application/json' -Body $ackBody -TimeoutSec 20 | Out-Null
    $script:LastPolicySyncAt = [DateTime]::UtcNow
  }
  catch {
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
  foreach ($root in $script:WatchRoots) {
    Get-ChildItem -LiteralPath $root -File -Force -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
      # Reconciliation is synchronous. Keep the control-plane heartbeat alive between files so
      # a large initial scan does not make a healthy Windows endpoint look disconnected.
      if ($script:ControlPlaneUrl -and ([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge 25) {
        Sync-FerrispectorPolicy
      }
      if (($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return }
      $path = $_.FullName
      $signature = "$($_.Length):$($_.LastWriteTimeUtc.Ticks)"
      if ($script:LastScanned[$path] -eq $signature) { return }
      try {
        Invoke-FerrispectorScan -Path $path
        $script:LastScanned[$path] = $signature
        if ($script:ControlPlaneUrl -and ([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge 25) {
          Sync-FerrispectorPolicy
        }
      }
      catch {
        Write-FerrispectorEvent @{
          integration = 'b89_ferrispector'
          event_type = 'scan_error'
          file_sha256 = ''
          error_code = 'FILE_SCAN_FAILED'
        }
      }
    }
  }
}

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { throw 'Ferrispector configuration is missing.' }
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json -ErrorAction Stop
if ($config.schema_version -ne 2) { throw 'Ferrispector config v1 uses a reusable enrollment secret. Re-run the installer with a fresh enrollment token.' }
$script:YaraPath = Join-Path $PSScriptRoot 'bin\yr.exe'
$script:RulesPath = [IO.Path]::GetFullPath([string]$config.rules_path)
$script:EventPath = [IO.Path]::GetFullPath([string]$config.events_path)
$script:FingerprintCatalogPath = [IO.Path]::GetFullPath([string]$config.fingerprints_path)
$script:DataRoot = Split-Path -Parent ([IO.Path]::GetFullPath($ConfigPath))
$script:RulesHash = (Get-FileHash -LiteralPath $script:RulesPath -Algorithm SHA256).Hash.ToLowerInvariant()
$script:ControlPlaneUrl = [string]$config.control_plane_url
$script:AgentToken = [string]$config.agent_credential
$script:LastPolicySyncAt = [DateTime]::MinValue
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

if ($Mode -eq 'Scan') {
  if (-not $ScanPath) { throw 'ScanPath is required in Scan mode.' }
  Invoke-FerrispectorScan -Path $ScanPath
  exit 0
}

$roots = @($config.watch_roots | ForEach-Object { [IO.Path]::GetFullPath([string]$_) } | Select-Object -Unique)
if ($roots.Count -eq 0) { throw 'At least one explicitly approved watch root is required.' }
$script:WatchRoots = $roots
$script:LastScanned = @{}
$script:ReconcileSentinel = '__B89_FERRISPECTOR_RECONCILE__'
$reconcileMinutes = 60
if ($config.reconcile_interval_minutes -is [int] -and $config.reconcile_interval_minutes -ge 5 -and $config.reconcile_interval_minutes -le 1440) {
  $reconcileMinutes = [int]$config.reconcile_interval_minutes
}
$script:Pending = [System.Collections.Concurrent.BlockingCollection[string]]::new(1000)
$script:Watchers = [Collections.Generic.List[IO.FileSystemWatcher]]::new()
$script:Subscriptions = [Collections.Generic.List[object]]::new()
$script:AttachedRoots = @{}
$script:RootWarnedAt = @{}
$script:HeartbeatPinger = $null
$script:UsbSentinel = '__B89_FERRISPECTOR_USB__'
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
      $script:AttachedRoots[$root] = $true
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
      $script:ControlPlaneUrl, $script:AgentToken, $script:EventPath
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

  # Scan the approved roots once at startup and reconcile periodically so an event missed
  # during a buffer overflow or restart is found on the next pass.
  Sync-FerrispectorPolicy
  Invoke-FerrispectorReconciliation
  $lastReconciliation = [DateTime]::UtcNow
  $script:PolicyRescanNeeded = $false
  while ($true) {
    $path = $null
    if (-not $script:Pending.TryTake([ref]$path, 1000)) {
      if (([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge 30) { Sync-FerrispectorPolicy }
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
    if ($path.StartsWith($script:UsbSentinel)) {
      try { Write-FerrispectorUsbEvent -DriveName $path.Substring($script:UsbSentinel.Length) } catch { }
      continue
    }
    if ($path -eq $script:ReconcileSentinel) {
      Write-FerrispectorEvent @{
        integration = 'b89_ferrispector'
        event_type = 'watcher_resync'
        error_code = 'WATCHER_BUFFER_OVERFLOW'
      }
      Invoke-FerrispectorReconciliation
      $lastReconciliation = [DateTime]::UtcNow
      continue
    }
    if (([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge 30) { Sync-FerrispectorPolicy }
    Start-Sleep -Milliseconds 800
    $nextPath = ''
    while ($script:Pending.TryTake([ref]$nextPath, 50)) {
      if ($nextPath.StartsWith($script:UsbSentinel)) {
        try { Write-FerrispectorUsbEvent -DriveName $nextPath.Substring($script:UsbSentinel.Length) } catch { }
      }
      elseif ($nextPath -ne $script:ReconcileSentinel) { $path = $nextPath }
      $nextPath = ''
    }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    try {
      $item = Get-Item -LiteralPath $path -Force
      $signature = "$($item.Length):$($item.LastWriteTimeUtc.Ticks)"
      if ($script:LastScanned[$path] -eq $signature) { continue }
      Invoke-FerrispectorScan -Path $path
      $script:LastScanned[$path] = $signature
      if ($script:ControlPlaneUrl -and ([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge 25) {
        Sync-FerrispectorPolicy
      }
    } catch {
      Write-FerrispectorEvent @{
        integration = 'b89_ferrispector'
        event_type = 'scan_error'
        file_sha256 = ''
        error_code = 'FILE_SCAN_FAILED'
      }
    }
  }
}
finally {
  if ($script:HeartbeatPinger) { $script:HeartbeatPinger.Dispose() }
  foreach ($watcher in $script:Watchers) { $watcher.EnableRaisingEvents = $false; $watcher.Dispose() }
  foreach ($subscription in $script:Subscriptions) { Unregister-Event -SourceIdentifier $subscription.Name -ErrorAction SilentlyContinue }
  $script:Pending.Dispose()
}
