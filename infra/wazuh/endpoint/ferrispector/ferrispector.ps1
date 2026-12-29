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
# El actualizador de los agentes hasta 1.5.2 copia bin\, policy\ y una lista fija de scripts en la que
# faltan estos dos. El paquete los repite en bin\ y aquí se reponen antes de cargarlos.
foreach ($companion in @('rabbitdlp-protect.ps1', 'rabbitdlp-clipboard-guard.ps1')) {
  $companionTarget = Join-Path $PSScriptRoot $companion
  $companionSource = Join-Path (Join-Path $PSScriptRoot 'bin') $companion
  if (-not (Test-Path -LiteralPath $companionTarget -PathType Leaf) -and (Test-Path -LiteralPath $companionSource -PathType Leaf)) {
    Copy-Item -LiteralPath $companionSource -Destination $companionTarget
  }
}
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
  # Resource limits of the inspection scope (docs/33): files above max_file_bytes are skipped and
  # counted; a cycle stops after max_files_per_cycle newly examined files (the cache lets the next
  # cycle continue) and waits file_pause_ms between examined files.
  max_file_bytes = @(256MB, 1MB, 4GB)
  max_files_per_cycle = @(50000, 100, 5000000)
  file_pause_ms = @(0, 0, 1000)
}
$script:StorageFlags = @{ EventWriteFailures = 0; RotationFailed = $false; QuarantineBlocked = $null; LastStatus = $null; LastCode = $null; LastEmitted = [DateTime]::MinValue }
$script:SkipReasons = @('symlink', 'reparse_point', 'not_regular', 'policy_not_ready', 'vanished', 'too_large', 'offline', 'locked')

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
    directories_excluded = 0; truncated = $false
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
  if ($reason -eq 'none' -and $Scan.truncated) { $reason = 'cycle_limit' }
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
    scope_mode = $script:ScopeMode; scope_exclusions = $script:ExclusionCount
    directories_excluded = $Scan.directories_excluded; scan_truncated = [bool]$Scan.truncated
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
      vanished = $Scan.skipped['vanished']; tooLarge = $Scan.skipped['too_large']; offline = $Scan.skipped['offline']; locked = $Scan.skipped['locked']
    }
    policyRevision = $Scan.policy_revision; storageStatus = $storage.storage_status; storageCode = $storage.storage_code
    scope = [ordered]@{
      mode = $script:ScopeMode; volumes = $Scan.roots_configured; exclusions = $script:ExclusionCount
      directoriesExcluded = $Scan.directories_excluded; truncated = [bool]$Scan.truncated
    }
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

# --- Evidencia del hallazgo (docs/33) ----------------------------------------------------------
# Decisión del dueño: el evento lleva la ruta, el nombre del archivo y la línea, y un extracto de la
# coincidencia ENMASCARADO (p. ej. «ghp_12••••••••AB»). Nunca el archivo ni la credencial en claro:
# el SIEM y Teams no deben convertirse en otra copia de la fuga. En el contexto alrededor de la
# coincidencia también se enmascara cualquier token largo.
function Get-FerrispectorMasked([string] $Text) {
  if (-not $Text) { return '' }
  $clean = $Text -replace '[\x00-\x1F\x7F]', ' '
  if ($clean.Length -le 6) { return ([string][char]0x2022) * $clean.Length }
  $keep = [Math]::Min(4, [Math]::Floor($clean.Length / 4))
  $hidden = [Math]::Max(3, [Math]::Min(12, $clean.Length - $keep - 2))
  return $clean.Substring(0, $keep) + (([string][char]0x2022) * $hidden) + $clean.Substring($clean.Length - 2)
}

function Protect-FerrispectorContext([string] $Text) {
  $clean = ($Text -replace '[\x00-\x1F\x7F]', ' ') -replace '\s+', ' '
  return [regex]::Replace($clean, '[A-Za-z0-9+/=_\-]{16,}', { param($found) Get-FerrispectorMasked $found.Value })
}

function Get-FerrispectorEvidence {
  param([Parameter(Mandatory = $true)][string] $Path, $Strings)
  $all = @($Strings | Where-Object { $_ })
  if ($all.Count -eq 0) { return @{} }
  $first = $all[0]
  $offset = [long]$first.offset
  $match = [string]$first.match
  $evidence = [ordered]@{
    match_count = $all.Count
    match_pattern = ([string]$first.identifier).TrimStart('$')
    match_offset = $offset
  }
  $excerpt = '[' + (Get-FerrispectorMasked $match) + ']'
  try {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try {
      # Número de línea (1 = primera), solo si la coincidencia está en los primeros 8 MB.
      if ($offset -le 8MB) {
        $lineNumber = 1; $remaining = $offset; $buffer = New-Object byte[] 65536
        while ($remaining -gt 0) {
          $read = $stream.Read($buffer, 0, [int][Math]::Min($buffer.Length, $remaining))
          if ($read -le 0) { break }
          for ($index = 0; $index -lt $read; $index++) { if ($buffer[$index] -eq 10) { $lineNumber++ } }
          $remaining -= $read
        }
        $evidence['match_line'] = $lineNumber
      }
      $before = [long][Math]::Min(48, $offset)
      $stream.Position = $offset - $before
      $length = [int][Math]::Min(4096, $before + [Text.Encoding]::UTF8.GetByteCount($match) + 48)
      $window = New-Object byte[] $length
      $read = $stream.Read($window, 0, $length)
      $text = [Text.Encoding]::UTF8.GetString($window, 0, $read)
    }
    finally { $stream.Dispose() }
    $at = $text.IndexOf($match)
    if ($at -ge 0) {
      $prefix = $text.Substring(0, $at); $suffix = $text.Substring($at + $match.Length)
      $prefix = $prefix.Substring($prefix.LastIndexOf("`n") + 1)
      $newline = $suffix.IndexOf("`n"); if ($newline -ge 0) { $suffix = $suffix.Substring(0, $newline) }
      $excerpt = (Protect-FerrispectorContext $prefix) + $excerpt + (Protect-FerrispectorContext $suffix)
    }
  }
  catch { }
  if ($excerpt.Length -gt 220) { $excerpt = $excerpt.Substring(0, 220) + [char]0x2026 }
  $evidence['match_excerpt'] = $excerpt.Trim()
  return $evidence
}

# Huella del secreto (1.5.1): HMAC-SHA256 con una clave aleatoria propia de la instalación sobre el
# valor coincidente normalizado, truncada a 32 hex. El mismo secreto en otro archivo del equipo da la
# misma huella y B89 avisa una sola vez por secreto y equipo; fuera del equipo no es reversible (un
# DNI no se recupera probando valores). Ni la clave ni el valor se emiten.
$script:SecretKey = $null

function Get-FerrispectorSecretKey([string] $Root) {
  if ($script:SecretKey) { return $script:SecretKey }
  $path = Join-Path $Root 'secret-fingerprint.key'
  $value = $null
  try { $value = ([IO.File]::ReadAllText($path)).Trim() } catch { }
  if (-not ($value -cmatch '^[0-9a-f]{64}$')) {
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $value = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    New-Item -ItemType Directory -Path $Root -Force | Out-Null
    $temp = $path + '.tmp'
    [IO.File]::WriteAllText($temp, $value + "`n", (New-Object Text.UTF8Encoding($false)))
    # Hereda el ACL privado de la carpeta de datos (solo SYSTEM y Administradores, lo fija el instalador).
    Move-Item -LiteralPath $temp -Destination $path -Force
  }
  $key = New-Object byte[] 32
  for ($index = 0; $index -lt 32; $index++) { $key[$index] = [Convert]::ToByte($value.Substring($index * 2, 2), 16) }
  $script:SecretKey = $key
  return $key
}

function ConvertTo-FerrispectorSecretText([string] $Text) {
  $clean = (($Text -replace '[\x00-\x1F\x7F]', ' ') -replace '\s+', ' ').Trim()
  return $clean.Trim([char[]]@('"', "'", '`'))
}

function Get-FerrispectorSecretFingerprint([byte[]] $Key, [string] $Text) {
  $hmac = New-Object Security.Cryptography.HMACSHA256 (,$Key)
  try { $hash = $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes((ConvertTo-FerrispectorSecretText $Text))) }
  finally { $hmac.Dispose() }
  return (-join ($hash | ForEach-Object { $_.ToString('x2') })).Substring(0, 32)
}

function Get-FerrispectorSecretEvidence([byte[]] $Key, $Strings) {
  $seen = New-Object 'Collections.Generic.List[string]'
  foreach ($item in @($Strings | Where-Object { $_ })) {
    $match = [string]$item.match
    if (-not (ConvertTo-FerrispectorSecretText $match)) { continue }
    $value = Get-FerrispectorSecretFingerprint $Key $match
    if (-not $seen.Contains($value)) { $seen.Add($value) }
  }
  if ($seen.Count -eq 0) { return @{} }
  return [ordered]@{
    secret_fingerprint = $seen[0]
    secret_fingerprints = ($seen | Select-Object -First 16) -join ','
    secret_count = $seen.Count
  }
}

function Add-FerrispectorFileFacts([hashtable] $Event, [IO.FileInfo] $Item) {
  $Event['file_path'] = $Item.FullName
  $Event['file_name'] = $Item.Name
  $Event['file_directory'] = $Item.DirectoryName
  $Event['file_modified_at'] = $Item.LastWriteTimeUtc.ToString('o')
}

# --- Contención en zonas de salida (docs/33) ----------------------------------------------------
# Un archivo con hallazgo que llega a una memoria USB o a una carpeta sincronizada con la nube se pone
# en cuarentena (o solo se alerta) en segundos. Lo decide la política (`egressControl`, apagada por
# defecto). Sin un driver de kernel no se puede impedir la copia antes de que ocurra: se deshace.
$script:EgressControl = @{ enabled = $false; zones = @(); action = 'quarantine' }
$script:FingerprintNames = @{}
$script:RemovableDrives = @{}
$script:CloudFolderPattern = [regex]::new('^[A-Za-z]:\\Users\\[^\\]+\\(?:OneDrive[^\\]*|Dropbox[^\\]*|Google Drive|iCloudDrive|Box)(?:\\|$)', 'IgnoreCase, CultureInvariant')

function Test-FerrispectorRemovableDrive([string] $Letter) {
  $key = $Letter.ToUpperInvariant()
  if (-not $script:RemovableDrives.ContainsKey($key)) {
    $removable = $false
    try { $removable = [IO.DriveInfo]::new($key + ':\').DriveType -eq [IO.DriveType]::Removable } catch { }
    if (-not $removable) { $removable = Test-FerrispectorUsbVolume -DriveLetter $key }
    $script:RemovableDrives[$key] = $removable
  }
  return [bool]$script:RemovableDrives[$key]
}

function Get-FerrispectorEgressZone([string] $Path) {
  if ($script:CloudFolderPattern.IsMatch($Path)) { return 'cloud' }
  if ($Path -match '^([A-Za-z]):\\' -and (Test-FerrispectorRemovableDrive $Matches[1])) { return 'usb' }
  return $null
}

function Get-FerrispectorFileOwner([string] $Path) {
  try { return [string](Get-Acl -LiteralPath $Path -ErrorAction Stop).Owner } catch { return '' }
}

# Cuentas del sistema por SID (el nombre cambia con el idioma de Windows): SYSTEM, LOCAL SERVICE,
# NETWORK SERVICE, grupos integrados (S-1-5-32-*) y TrustedInstaller.
function Test-FerrispectorSystemAccount([string] $Account) {
  if (-not $Account) { return $true }
  try {
    $sid = if ($Account -match '^S-1-') { $Account } else { ([Security.Principal.NTAccount]$Account).Translate([Security.Principal.SecurityIdentifier]).Value }
  }
  catch { return $false }
  return $sid -match '^S-1-5-(18|19|20|32-\d+|80-956008885-.*)$'
}

# Persona con sesión en la consola: una memoria USB en FAT/exFAT no guarda dueño del archivo.
$script:ConsoleUser = @{ name = ''; at = [DateTime]::MinValue }
function Get-FerrispectorConsoleUser {
  if (([DateTime]::UtcNow - $script:ConsoleUser.at).TotalSeconds -ge 60) {
    $name = ''
    try { $name = [string](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).UserName } catch { }
    $script:ConsoleUser = @{ name = $name; at = [DateTime]::UtcNow }
  }
  return $script:ConsoleUser.name
}

function Get-FerrispectorDocumentLabel([string] $Hash) {
  if ($Hash -and $script:FingerprintNames.ContainsKey($Hash)) { return [string]$script:FingerprintNames[$Hash] }
  return ''
}

# Qué hizo la persona, en una frase con el nombre y la ruta del archivo (docs/33). La regla 101132
# la muestra tal cual: «B89\ana copió «clientes.xlsx» (E:\clientes.xlsx) a la memoria USB E:».
function Set-FerrispectorUserAction([hashtable] $Event, [string] $Zone, [string] $Path, [string] $Owner) {
  $name = [IO.Path]::GetFileName($Path)
  $quoted = [string][char]0x00AB + $name + [string][char]0x00BB + ' (' + $Path + ')'
  $document = Get-FerrispectorDocumentLabel ([string]$Event['file_sha256'])
  if ($document) { $quoted += ', copia del documento protegido ' + [string][char]0x00AB + $document + [string][char]0x00BB }
  switch ($Zone) {
    'usb' {
      $Event['user_action'] = 'copy_to_usb'
      $drive = if ($Path -match '^([A-Za-z]:)') { ' ' + $Matches[1].ToUpperInvariant() } else { '' }
      $Event['user_action_text'] = 'copió ' + $quoted + ' a la memoria USB' + $drive
    }
    'cloud' {
      $Event['user_action'] = 'sync_to_cloud'
      $service = if ($Path -match '\\(OneDrive[^\\]*|Dropbox[^\\]*|Google Drive|iCloudDrive|Box)(?:\\|$)') { $Matches[1] } else { 'la nube' }
      $Event['user_action_text'] = 'puso ' + $quoted + ' en la carpeta sincronizada ' + $service
    }
  }
  $user = $Owner
  if (Test-FerrispectorSystemAccount $user) { $user = Get-FerrispectorConsoleUser }
  if (-not $user) { $user = 'Alguien' }
  $Event['user_name'] = $user
}

function Get-FerrispectorCloudRoots {
  $roots = [Collections.Generic.List[string]]::new()
  $users = Join-Path $env:SystemDrive 'Users'
  foreach ($profile in @(Get-ChildItem -LiteralPath $users -Directory -Force -ErrorAction SilentlyContinue)) {
    foreach ($folder in @(Get-ChildItem -LiteralPath $profile.FullName -Directory -Force -ErrorAction SilentlyContinue)) {
      if ($script:CloudFolderPattern.IsMatch($folder.FullName)) { $roots.Add($folder.FullName) }
    }
  }
  return $roots.ToArray()
}

# --- Bloqueo de copiar y pegar (docs/33) ----------------------------------------------------------
# El agente corre como SYSTEM en la sesión 0 y no ve el portapapeles de nadie. Por eso un vigilante
# (rabbitdlp-clipboard-guard.ps1) corre en la sesión de cada persona. El agente le publica qué buscar
# en un archivo legible por los usuarios, SIN rutas ni nombres en claro: solo huellas SHA-256 de los
# documentos protegidos y de las rutas (en minúsculas) donde encontró hallazgos. El vigilante vacía
# el portapapeles y deja el aviso en una bandeja donde los usuarios pueden escribir pero no leer; el
# agente lo valida, toma como autor al dueño NTFS del aviso (no lo que diga el aviso) y lo envía.
$script:GuardRoot = Join-Path $env:ProgramData 'B89\RabbitDLP\Guard'
$script:GuardStateHash = ''
$script:GuardPrepared = $false
$script:ProtectedPaths = @{}
$script:ProtectedPathsDirty = $false
$script:LastGuardPublishAt = [DateTime]::MinValue
$script:RuleLabels = @{
  B89_CRED_PRIVATE_KEY_PEM = 'una clave privada'; B89_CRED_GITHUB_TOKEN = 'un token de GitHub'
  B89_CRED_SLACK_TOKEN = 'un token de Slack'; B89_CRED_GOOGLE_API_KEY = 'una clave de API de Google'
  B89_CRED_AZURE_STORAGE_KEY = 'una clave de Azure Storage'; B89_CRED_OPENAI_API_KEY = 'una clave de API de OpenAI'
  B89_CRED_AWS_ACCESS_KEY_PAIR = 'claves de acceso de AWS'; B89_SECRET_DATABASE_CONNECTION = 'una cadena de conexión con contraseña'
  B89_SECRET_CREDENTIAL_ASSIGNMENT = 'una contraseña o secreto'; B89_PII_PERU_DNI_CONTEXTUAL = 'un DNI'
  B89_PII_PERU_RUC_CONTEXTUAL = 'un RUC'; B89_PII_EIGHT_DIGITS = 'un número de 8 dígitos'
  B89_DLP_EXACT_FILE_FINGERPRINT = 'un documento protegido'
}

function Get-FerrispectorTextSha256([string] $Text) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-', '').ToLowerInvariant() }
  finally { $sha.Dispose() }
}

function Set-FerrispectorProtectedPath([string] $Path, [string] $RuleId) {
  $key = Get-FerrispectorTextSha256 $Path.ToLowerInvariant()
  if ($RuleId) {
    if ($script:ProtectedPaths[$key] -ne $RuleId -and $script:ProtectedPaths.Count -lt 50000) {
      $script:ProtectedPaths[$key] = $RuleId; $script:ProtectedPathsDirty = $true
    }
  }
  elseif ($script:ProtectedPaths.ContainsKey($key)) { $script:ProtectedPaths.Remove($key); $script:ProtectedPathsDirty = $true }
}

function Initialize-FerrispectorGuardRoot {
  if ($script:GuardPrepared) { return }
  $spool = Join-Path $script:GuardRoot 'spool'
  New-Item -ItemType Directory -Path $spool -Force | Out-Null
  # Usuarios: leen el estado; en la bandeja solo crean archivos (no listan, no leen, no borran).
  & icacls.exe $script:GuardRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
  & icacls.exe $spool /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(WD,AD,S)' | Out-Null
  $first = $LASTEXITCODE
  & icacls.exe $spool /grant '*S-1-5-32-545:(OI)(IO)(WD,AD,WA,S)' | Out-Null
  $script:GuardPrepared = $first -eq 0 -and $LASTEXITCODE -eq 0
}

function Test-FerrispectorClipboardEnabled {
  return [bool]($script:EgressControl.enabled -and 'clipboard' -in @($script:EgressControl.zones) -and -not (Test-FerrispectorBypass -Control 'quarantine'))
}

function Publish-FerrispectorClipboardGuard {
  $enabled = Test-FerrispectorClipboardEnabled
  if (-not $enabled -and -not (Test-Path -LiteralPath $script:GuardRoot)) { return }
  try {
    Initialize-FerrispectorGuardRoot
    $state = [ordered]@{
      schema = 1
      enabled = $enabled
      action = if ($script:EgressControl.action -eq 'alert') { 'alert' } else { 'block' }
      enabledRuleIds = @($script:EnabledRuleIds.Keys | Sort-Object)
      fingerprintsSha256 = @(if ($enabled) { $script:FingerprintSet.Keys | Sort-Object })
      protectedPathsSha256 = @(if ($enabled) { $script:ProtectedPaths.Keys | Sort-Object })
    }
    $json = $state | ConvertTo-Json -Depth 4 -Compress
    $hash = Get-FerrispectorTextSha256 $json
    $script:ProtectedPathsDirty = $false
    $script:LastGuardPublishAt = [DateTime]::UtcNow
    if ($hash -eq $script:GuardStateHash) { return }
    $target = Join-Path $script:GuardRoot 'state.json'
    $temporary = $target + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    [IO.File]::WriteAllText($temporary, $json, [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $temporary -Destination $target -Force
    $script:GuardStateHash = $hash
  }
  catch { Write-FerrispectorDiagnostic -Code 'CLIPBOARD_GUARD_STATE_FAILED' -ErrorRecord $_ }
}

function Get-FerrispectorSpoolOwner([string] $Path) {
  try {
    $owner = [string](Get-Acl -LiteralPath $Path -ErrorAction Stop).Owner
    if ($owner -and -not (Test-FerrispectorSystemAccount $owner)) { return $owner }
  } catch { }
  return ''
}

# Avisos del vigilante. Solo se confía en lo que el agente puede comprobar: la regla tiene que estar
# activa en la política, la ruta del archivo copiado (si la hay) se vuelve a leer aquí y el autor es
# el dueño del aviso en NTFS.
function Invoke-FerrispectorClipboardSpool {
  $spool = Join-Path $script:GuardRoot 'spool'
  if (-not (Test-Path -LiteralPath $spool -PathType Container)) { return }
  $files = @(Get-ChildItem -LiteralPath $spool -Filter '*.json' -File -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc)
  if ($files.Count -gt 500) {
    foreach ($extra in $files[0..($files.Count - 401)]) { Remove-Item -LiteralPath $extra.FullName -Force -ErrorAction SilentlyContinue }
    $files = @($files | Select-Object -Last 400)
  }
  foreach ($file in @($files | Select-Object -First 50)) {
    try {
      if ($file.Length -gt 16KB) { continue }
      $owner = Get-FerrispectorSpoolOwner $file.FullName
      $notice = [IO.File]::ReadAllText($file.FullName) | ConvertFrom-Json -ErrorAction Stop
      $kind = [string]$notice.kind
      $ruleId = [string]$notice.rule_id
      if ($kind -notin @('text', 'file')) { continue }
      if ($kind -eq 'file' -and -not $ruleId -and $notice.file_path) {
        $ruleId = [string]$script:ProtectedPaths[(Get-FerrispectorTextSha256 ([string]$notice.file_path).ToLowerInvariant())]
      }
      if ($ruleId -ne 'B89_DLP_EXACT_FILE_FINGERPRINT' -and -not $script:EnabledRuleIds.ContainsKey($ruleId)) { continue }
      $action = if ([string]$notice.action -eq 'blocked') { 'blocked' } else { 'alerted' }
      $process = ([string]$notice.process_name -replace '[^A-Za-z0-9._ -]', '')
      if ($process.Length -gt 80) { $process = $process.Substring(0, 80) }
      $user = if ($owner) { $owner } else { (([string]$notice.user_name) -replace '[\x00-\x1F\x7F]', '') }
      if (-not $user) { $user = 'Alguien' }
      $label = [string]$script:RuleLabels[$ruleId]
      $from = if ($process) { ' desde ' + $process } else { '' }
      $event = @{
        integration = 'b89_ferrispector'
        event_type = 'match'
        endpoint = $env:COMPUTERNAME
        yara_rule_id = $ruleId
        egress_zone = 'clipboard'
        egress_action = $action
        user_name = $user
        policy_sha256 = $script:PolicyHash
      }
      if ($process) { $event['process_name'] = $process }
      if ($kind -eq 'text') {
        $event['user_action'] = 'clipboard_copy_text'
        $event['user_action_text'] = 'copió con Ctrl+C un texto con ' + $label + $from
        $excerpt = [string]$notice.match_excerpt
        if ($excerpt) {
          $excerpt = Protect-FerrispectorContext $excerpt
          if ($excerpt.Length -gt 220) { $excerpt = $excerpt.Substring(0, 220) + [char]0x2026 }
          $event['match_excerpt'] = $excerpt
        }
      }
      else {
        $path = [string]$notice.file_path
        if (-not $path -or $path.Length -gt 1024 -or -not [IO.Path]::IsPathRooted($path)) { continue }
        $item = [IO.FileInfo]::new($path)
        $event['user_action'] = 'clipboard_copy_file'
        $quoted = [string][char]0x00AB + $item.Name + [string][char]0x00BB + ' (' + $item.FullName + ')'
        if ($item.Exists) {
          Add-FerrispectorFileFacts $event $item
          $event['file_extension'] = $item.Extension.ToLowerInvariant()
          $event['file_size_bytes'] = [long]$item.Length
          try { $event['file_sha256'] = Get-FerrispectorSha256 -Path $item.FullName } catch { }
        }
        else { $event['file_path'] = $item.FullName; $event['file_name'] = $item.Name }
        $document = Get-FerrispectorDocumentLabel ([string]$event['file_sha256'])
        if ($document) { $event['fingerprint_name'] = $document; $quoted += ', copia del documento protegido ' + [string][char]0x00AB + $document + [string][char]0x00BB }
        $event['user_action_text'] = 'copió con Ctrl+C el archivo ' + $quoted + ' (contiene ' + $label + ')' + $from
      }
      Write-FerrispectorEvent $event
    }
    catch { }
    finally { Remove-Item -LiteralPath $file.FullName -Force -ErrorAction SilentlyContinue }
  }
}

# Tarea en la sesión de cada usuario (grupo Usuarios): arranca al iniciar sesión y cada 5 minutos
# vuelve a lanzarlo si alguien lo cerró. Solo existe mientras la política pida la zona «clipboard».
function Sync-FerrispectorClipboardTask {
  $taskName = 'RabbitDLP Portapapeles'
  $wanted = $script:EgressControl.enabled -and 'clipboard' -in @($script:EgressControl.zones)
  $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  if (-not $wanted) {
    if ($existing) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue }
    return
  }
  $guardScript = Join-Path $PSScriptRoot 'rabbitdlp-clipboard-guard.ps1'
  if (-not (Test-Path -LiteralPath $guardScript -PathType Leaf)) { return }
  $powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $conhost = Join-Path $env:SystemRoot 'System32\conhost.exe'
  $arguments = "-NoProfile -NonInteractive -Sta -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File `"$guardScript`""
  # conhost --headless evita que se vea una ventana de consola al iniciar sesión.
  if (Test-Path -LiteralPath $conhost) { $execute = $conhost; $arguments = "--headless `"$powerShell`" " + $arguments } else { $execute = $powerShell }
  if ($existing -and $existing.Actions.Count -eq 1 -and $existing.Actions[0].Arguments -eq $arguments) { return }
  $action = New-ScheduledTaskAction -Execute $execute -Argument $arguments
  $triggers = @(
    (New-ScheduledTaskTrigger -AtLogOn),
    (New-ScheduledTaskTrigger -Once -At ([DateTime]::Now.AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 5))
  )
  $principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -Hidden
  Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $triggers -Principal $principal -Settings $settings `
    -Description 'RabbitDLP: impide copiar credenciales y documentos protegidos con Ctrl+C.' -Force | Out-Null
  Start-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
}

# Revisa una unidad extraíble al conectarse (o al arrancar) y la vigila mientras esté conectada.
function Invoke-FerrispectorRemovableScan([string] $DriveName) {
  if (-not $script:EgressControl.enabled -or 'usb' -notin @($script:EgressControl.zones)) { return }
  $letter = $DriveName.Trim().TrimEnd('\').TrimEnd(':')
  if ($letter -notmatch '^[A-Za-z]$') { return }
  $script:RemovableDrives.Remove($letter.ToUpperInvariant())
  if (-not (Test-FerrispectorRemovableDrive $letter)) { return }
  $root = $letter.ToUpperInvariant() + ':\'
  if (-not (Test-Path -LiteralPath $root -PathType Container)) { return }
  if ($script:WatchRoots -notcontains $root) { $script:WatchRoots = @($script:WatchRoots) + $root; Connect-FerrispectorWatchers }
  $budget = 20000
  foreach ($file in @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue)) {
    if ($budget-- -le 0) { break }
    $null = Invoke-FerrispectorScopedFile -Item $file
  }
}

# SHA-256 con lectura compartida. Un archivo en uso lanza IOException (Get-FileHash la envolvía en
# WriteErrorException y cada archivo bloqueado acababa como alerta de escaneo).
function Get-FerrispectorSha256 {
  param([Parameter(Mandatory = $true)][string] $Path)
  $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
  finally { $sha.Dispose(); $stream.Dispose() }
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

function Get-FerrispectorOptionalPolicyList {
  # $null when the console omits the field. Windows PowerShell 5.1 unwraps a one-element JSON array.
  param($Policy, [Parameter(Mandatory = $true)][string] $Name)
  $property = $Policy.PSObject.Properties[$Name]
  if (-not $property) { return $null }
  $value = $property.Value
  # Windows PowerShell 5.1 turns both JSON null and [] into $null. A present property with no
  # value clears the catalog. Python still rejects JSON null. The console omits the field to
  # leave the previous catalog alone, and it does not send null.
  if ($null -eq $value) { return ,@() }
  if ($value -is [string]) { $items = @($value) }
  elseif ($value -is [System.Array] -or $value -is [System.Collections.IEnumerable]) {
    $items = @($value | ForEach-Object { $_ })
  }
  else { throw 'DLP policy response has an unsupported format.' }
  # Unary comma: PowerShell otherwise unwraps a one-element array into the string itself.
  return ,$items
}

function Get-FerrispectorAppliedTextFingerprints {
  # An if-expression that yields an empty array becomes $null when assigned. AllowEmptyCollection
  # still rejects $null, so an omitted fingerprintsTextV1 with an empty local catalog made every
  # sync throw and the endpoint never acknowledged the console policy.
  param($PolicyList)
  if ($null -ne $PolicyList) { $items = @($PolicyList) }
  else { $items = @($script:TextFingerprintSet.Keys) }
  if ($null -eq $items) { $items = @() }
  return ,([string[]]$items)
}

function Read-FerrispectorTextFingerprints {
  param([Parameter(Mandatory = $true)][string] $Path)
  $set = @{}
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $set }
  foreach ($line in (Get-Content -LiteralPath $Path -ErrorAction Stop)) {
    $value = $line.Trim()
    if (-not $value -or $value.StartsWith('#')) { continue }
    if ($value -notmatch '^text-v1:[0-9a-fA-F]{64}$') { throw 'The local text fingerprint catalog contains an invalid value.' }
    if ($set.Count -ge 100000) { throw 'The local text fingerprint catalog contains an invalid value.' }
    $set[('text-v1:' + $value.Substring(8).ToLowerInvariant())] = $true
  }
  return $set
}

function Write-FerrispectorTextFingerprintCatalog {
  param([AllowEmptyCollection()][string[]] $Values, [Parameter(Mandatory = $true)][int] $Revision)
  $lines = New-Object System.Collections.Generic.List[string]
  $lines.Add('# Managed by B89 DLP policy revision ' + $Revision)
  foreach ($value in @($Values | Sort-Object)) { if ($value) { $lines.Add([string]$value) } }
  $temporary = $script:TextFingerprintCatalogPath + '.sync'
  [IO.File]::WriteAllLines($temporary, $lines, [Text.UTF8Encoding]::new($false))
  Move-Item -LiteralPath $temporary -Destination $script:TextFingerprintCatalogPath -Force
}

function Test-FerrispectorTextFingerprintCandidate {
  param([Parameter(Mandatory = $true)][string] $Path)
  try {
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
      $buffer = New-Object byte[] 5
      $read = $stream.Read($buffer, 0, 5)
      if ($read -ge 5 -and $buffer[0] -eq 0x25 -and $buffer[1] -eq 0x50 -and $buffer[2] -eq 0x44 -and $buffer[3] -eq 0x46 -and $buffer[4] -eq 0x2D) { return $true }
      if ($read -ge 4 -and $buffer[0] -eq 0x50 -and $buffer[1] -eq 0x4B -and $buffer[2] -eq 3 -and $buffer[3] -eq 4) { return $true }
      return $false
    }
    finally { $stream.Dispose() }
  }
  catch { return $false }
}

function Get-FerrispectorProtectToolPath {
  $directory = Split-Path -Parent $script:YaraPath
  foreach ($name in @('rabbitdlp-protect.exe', 'rabbitdlp-protect')) {
    $candidate = Join-Path $directory $name
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
  }
  return (Join-Path $directory 'rabbitdlp-protect.exe')
}

function ConvertTo-FerrispectorProcessArgument {
  param([Parameter(Mandatory = $true)][string] $Value)
  return '"' + $Value.Replace('"', '\"') + '"'
}

function ConvertTo-FerrispectorTextFingerprintAnswer {
  param($Answer)
  if ($Answer.status -eq 'fingerprinted' -and [string]$Answer.fingerprint -match '^text-v1:[0-9a-f]{64}$') {
    return @{ fingerprint = [string]$Answer.fingerprint }
  }
  $code = [string]$Answer.code
  if ($code -in @('no_text', 'encrypted_document', 'unsupported_format')) { return @{} }
  $map = @{
    limit_exceeded = 'TEXT_FINGERPRINT_LIMIT'
    invalid_document = 'TEXT_FINGERPRINT_INVALID'
    timed_out = 'TEXT_FINGERPRINT_TIMEOUT'
    extractor_failed = 'TEXT_FINGERPRINT_FAILED'
  }
  if ($map.ContainsKey($code)) { return @{ error = [string]$map[$code] } }
  return @{ error = 'TEXT_FINGERPRINT_FAILED' }
}

function Invoke-FerrispectorTextFingerprint {
  # Empty catalog: do not start the helper. Soft misses stay silent. A hard failure is a scan error
  # and is not, by itself, a reason to encrypt or quarantine.
  param([Parameter(Mandatory = $true)][string] $Path)
  if (-not $script:TextFingerprintSet -or $script:TextFingerprintSet.Count -eq 0) { return $null }
  if (-not (Test-FerrispectorTextFingerprintCandidate -Path $Path)) { return $null }
  $tool = Get-FerrispectorProtectToolPath
  if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { return @{ error = 'TEXT_FINGERPRINT_FAILED' } }
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $tool
  $psi.Arguments = 'fingerprint --in ' + (ConvertTo-FerrispectorProcessArgument $Path)
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.CreateNoWindow = $true
  $process = New-Object System.Diagnostics.Process
  $process.StartInfo = $psi
  $stdoutTask = $null
  $stderrTask = $null
  try {
    if (-not $process.Start()) { return @{ error = 'TEXT_FINGERPRINT_FAILED' } }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(12000)) {
      try { $process.Kill() } catch { }
      try { $process.WaitForExit(2000) } catch { }
      try { $null = $stdoutTask.GetAwaiter().GetResult() } catch { }
      try { $null = $stderrTask.GetAwaiter().GetResult() } catch { }
      return @{ error = 'TEXT_FINGERPRINT_TIMEOUT' }
    }
    $process.WaitForExit()
    $stdout = [string]$stdoutTask.GetAwaiter().GetResult()
    $null = $stderrTask.GetAwaiter().GetResult()
  }
  catch { return @{ error = 'TEXT_FINGERPRINT_FAILED' } }
  finally { if ($process) { $process.Dispose() } }
  $line = @([regex]::Split([string]$stdout, '\r?\n') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) | Select-Object -Last 1
  if (-not $line) { return @{ error = 'TEXT_FINGERPRINT_FAILED' } }
  try { $answer = $line | ConvertFrom-Json -ErrorAction Stop }
  catch { return @{ error = 'TEXT_FINGERPRINT_FAILED' } }
  $mapped = ConvertTo-FerrispectorTextFingerprintAnswer -Answer $answer
  if ($mapped.error) { return $mapped }
  if ($mapped.fingerprint -and $script:TextFingerprintSet.ContainsKey([string]$mapped.fingerprint)) { return $mapped }
  return $null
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

  $fileHash = Get-FerrispectorSha256 -Path $fullPath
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
    Add-FerrispectorFileFacts $fingerprintEvent $item
    $documentName = Get-FerrispectorDocumentLabel $fileHash
    if ($documentName) { $fingerprintEvent['fingerprint_name'] = $documentName }
  }

  $ruleEvents = [Collections.Generic.List[hashtable]]::new()
  $script:RabbitDlpOpaqueCode = $null
  # yr 1.x: --compiled-rules is a flag and RULES_PATH is variadic, so all options go before the two
  # positionals. The old order failed every scan with "unexpected argument" (YARA_X_SCAN_FAILED).
  # -s: cada coincidencia trae patrón, posición y texto; el agente solo envía su extracto enmascarado.
  $output = @(& $script:YaraPath scan --compiled-rules --output-format=ndjson -s -m -g $script:RulesPath $fullPath 2>$null)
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
      $ruleEvent = @{
        integration = 'b89_ferrispector'
        event_type = 'match'
        endpoint = $env:COMPUTERNAME
        yara_rule_id = [string]$ruleId
        file_sha256 = $fileHash
        file_extension = $item.Extension.ToLowerInvariant()
        file_size_bytes = [long]$item.Length
        policy_sha256 = $script:PolicyHash
      }
      Add-FerrispectorFileFacts $ruleEvent $item
      $strings = @($result.rules | Where-Object { [string]$_.identifier -eq [string]$ruleId } | ForEach-Object { $_.strings })
      $evidence = Get-FerrispectorEvidence -Path $fullPath -Strings $strings
      foreach ($key in @($evidence.Keys)) { $ruleEvent[$key] = $evidence[$key] }
      $secretFacts = Get-FerrispectorSecretEvidence (Get-FerrispectorSecretKey $script:DataRoot) $strings
      foreach ($key in @($secretFacts.Keys)) { $ruleEvent[$key] = $secretFacts[$key] }
      $ruleEvents.Add($ruleEvent)
    }
  } }

  if ($channel -and $exitCode -eq 0) {
    # Cifrado al salir: segunda pasada sobre el texto de Office, PDF y ZIP.
    $known = @($ruleEvents | ForEach-Object { $_.yara_rule_id })
    foreach ($ruleId in @(Get-FerrispectorDocumentRuleIds -Path $fullPath | Where-Object { $_ -notin $known })) {
      $documentEvent = @{
        integration = 'b89_ferrispector'
        event_type = 'match'
        endpoint = $env:COMPUTERNAME
        yara_rule_id = $ruleId
        file_sha256 = $fileHash
        file_extension = $item.Extension.ToLowerInvariant()
        file_size_bytes = [long]$item.Length
        policy_sha256 = $script:PolicyHash
      }
      Add-FerrispectorFileFacts $documentEvent $item
      $ruleEvents.Add($documentEvent)
    }
  }

  $textEvent = $null
  $textError = $null
  $textResult = Invoke-FerrispectorTextFingerprint -Path $fullPath
  if ($textResult -and $textResult.error) { $textError = [string]$textResult.error }
  elseif ($textResult -and $textResult.fingerprint) {
    $textEvent = @{
      integration = 'b89_ferrispector'
      event_type = 'match'
      endpoint = $env:COMPUTERNAME
      yara_rule_id = 'B89_DLP_TEXT_FINGERPRINT'
      text_fingerprint = [string]$textResult.fingerprint
      file_sha256 = $fileHash
      file_extension = $item.Extension.ToLowerInvariant()
      file_size_bytes = [long]$item.Length
      policy_sha256 = $script:PolicyHash
    }
    # Ferrispector PR #4: solo con catálogo fingerprintsTextV1 (la API de B89 aún no lo envía).
    Add-FerrispectorFileFacts $textEvent $item
  }

  # Ruta con hallazgo: el vigilante del portapapeles la reconoce por su huella (sin la ruta en claro).
  $protectedRule = if ($fingerprintEvent) { 'B89_DLP_EXACT_FILE_FINGERPRINT' } elseif ($ruleEvents.Count) { [string]$ruleEvents[0]['yara_rule_id'] } else { '' }
  if ($exitCode -eq 0) { Set-FerrispectorProtectedPath $fullPath $protectedRule }

  # Zona de salida: USB o nube. Se marca cada evento con la zona, el dueño del archivo y la acción.
  $quarantined = $false
  $egressHandled = $false
  $zone = $null
  if ($script:EgressControl.enabled -and ($fingerprintEvent -or $ruleEvents.Count -gt 0)) {
    $zone = Get-FerrispectorEgressZone $fullPath
    if ($zone -and $zone -in @($script:EgressControl.zones)) {
      $owner = Get-FerrispectorFileOwner $fullPath
      $action = 'alerted'
      $quarantineId = $null
      if ($script:EgressControl.action -eq 'quarantine') {
        if (Test-FerrispectorBypass -Control 'quarantine') { $action = 'bypassed' }
        else {
          $blocked = Get-FerrispectorQuarantineBlock -Incoming ([long]$item.Length)
          if ($blocked) { $script:StorageFlags.QuarantineBlocked = $blocked; $action = 'failed' }
          else {
            $result = Move-RabbitDlpFileToQuarantine -Path $fullPath -Sha256 $fileHash -DataRoot $script:DataRoot
            $action = if ($result.status -eq 'quarantined') { 'quarantined' } else { 'failed' }
            $quarantineId = $result.id
            $quarantined = $action -eq 'quarantined'
          }
        }
      }
      $egressHandled = $true
      foreach ($egressEvent in @($ruleEvents) + @($fingerprintEvent | Where-Object { $_ })) {
        $egressEvent['egress_zone'] = $zone
        $egressEvent['egress_action'] = $action
        $egressEvent['file_owner'] = $owner
        Set-FerrispectorUserAction $egressEvent $zone $fullPath $owner
        if ($quarantineId) { $egressEvent['quarantine_id'] = $quarantineId; $egressEvent['quarantine_status'] = 'quarantined' }
      }
    }
  }

  if ($fingerprintEvent -and -not $egressHandled) {
    if ($script:QuarantineExactFingerprints -and (Test-FerrispectorBypass -Control 'quarantine')) {
      # Permiso temporal: se detecta y se informa, pero el archivo no se mueve.
      $fingerprintEvent['quarantine_status'] = 'bypassed'
      $fingerprintEvent['bypass_id'] = [string]$script:Bypass.Id
    }
    elseif ($script:QuarantineExactFingerprints) {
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
  $encryptFor = @(@($fingerprintEvent) + @($textEvent) + @($ruleEvents) | Where-Object { $_ -and $_.yara_rule_id -notin $script:RabbitDlpDetectOnlyRules })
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
  if ($textError -and $script:LastScanOutcome -eq 'examined') { $script:LastScanOutcome = 'failed' }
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
  if ($textError) {
    Write-FerrispectorEvent @{
      integration = 'b89_ferrispector'
      event_type = 'scan_error'
      file_sha256 = $fileHash
      file_extension = $item.Extension.ToLowerInvariant()
      error_code = $textError
    }
  }
  if ($textEvent) { Write-FerrispectorEvent $textEvent }
  foreach ($event in $ruleEvents) { Write-FerrispectorEvent $event }
}

# --- Permiso temporal (bypass) -------------------------------------------------------------
# El administrador suspende en este equipo el control USB, la cuarentena o ambos durante un
# tiempo acotado. El plazo se mide con un reloj monotónico local a partir de `remainingSeconds`
# (no con `expiresAt`), así un reloj de Windows desajustado no alarga el permiso. Al vencer, los
# controles vuelven aunque no haya conexión. El estado no se guarda en disco: tras un reinicio el
# agente arranca con los controles activos hasta que la consola vuelva a entregar el permiso.
$script:BypassClock = [Diagnostics.Stopwatch]::StartNew()
$script:Bypass = $null

function Test-FerrispectorBypass {
  param([Parameter(Mandatory = $true)][ValidateSet('usb', 'quarantine')][string] $Control)
  $bypass = $script:Bypass
  if (-not $bypass) { return $false }
  if ($script:BypassClock.Elapsed.TotalSeconds -ge $bypass.DeadlineSeconds) { return $false }
  return [bool]$bypass.Controls[$Control]
}

function Get-FerrispectorEffectiveUsbPolicy {
  $policy = $script:UsbControlPolicy
  if ($policy -and $policy.enabled -and (Test-FerrispectorBypass -Control 'usb')) {
    return @{ enabled = $false; supportedPlanConfirmed = $false; allowedGroups = @() }
  }
  return $policy
}

function Write-FerrispectorBypassEvent {
  param([Parameter(Mandatory = $true)][string] $Type, [Parameter(Mandatory = $true)] $Bypass, [string] $EndReason = '')
  $event = @{
    integration = 'b89_ferrispector'
    event_type = $Type
    endpoint = $env:COMPUTERNAME
    bypass_id = [string]$Bypass.Id
    bypass_controls = (@($Bypass.Controls.Keys | Sort-Object) -join ',')
  }
  if ($Type -eq 'bypass_started') { $event['bypass_duration_seconds'] = [int]$Bypass.GrantedSeconds }
  if ($EndReason) { $event['bypass_end_reason'] = $EndReason }
  Write-FerrispectorEvent $event
}

function Stop-FerrispectorBypass {
  param([Parameter(Mandatory = $true)][ValidateSet('expired', 'revoked', 'replaced')][string] $Reason)
  $bypass = $script:Bypass
  if (-not $bypass) { return }
  $script:Bypass = $null
  Write-FerrispectorBypassEvent -Type 'bypass_ended' -Bypass $bypass -EndReason $Reason
  if ($bypass.Controls['usb']) {
    try { $script:UsbControlStatus = Set-RabbitDlpUsbPolicy -Policy (Get-FerrispectorEffectiveUsbPolicy) -DataRoot $script:DataRoot }
    catch {
      $failCode = if ((Get-RabbitDlpUsbEngine -Policy $script:UsbControlPolicy) -eq 'windows-local') { 'LOCAL_APPLY_FAILED' } else { 'DEFENDER_APPLY_FAILED' }
      $script:UsbControlStatus = @{ status = 'error'; code = $failCode }
    }
  }
  if ($bypass.Controls['quarantine']) {
    # Fail closed: lo que quedó en las carpetas vigiladas durante el permiso se vuelve a revisar
    # y, si coincide con una huella, se pone en cuarentena.
    if ($script:LastScanned) { $script:LastScanned.Clear() }
    $script:PolicyRescanNeeded = $true
  }
}

# Llamada en cada vuelta del bucle principal: vence el permiso sin depender de la red.
function Invoke-FerrispectorBypassExpiry {
  if ($script:Bypass -and $script:BypassClock.Elapsed.TotalSeconds -ge $script:Bypass.DeadlineSeconds) {
    Stop-FerrispectorBypass -Reason 'expired'
  }
}

function Update-FerrispectorBypass {
  param($Granted)
  Invoke-FerrispectorBypassExpiry
  if ($null -eq $Granted) {
    if ($script:Bypass) { Stop-FerrispectorBypass -Reason 'revoked' }
    return
  }
  $remaining = 0
  $controls = @($Granted.controls)
  if (-not ($Granted.id -is [string]) -or $Granted.id -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' -or
      -not [int]::TryParse([string]$Granted.remainingSeconds, [ref]$remaining) -or $remaining -lt 1 -or $remaining -gt 28800 -or
      $controls.Count -lt 1 -or $controls.Count -gt 2 -or @($controls | Where-Object { $_ -notin @('usb', 'quarantine') }).Count -gt 0) {
    # Un permiso con formato desconocido nunca relaja controles.
    if ($script:Bypass) { Stop-FerrispectorBypass -Reason 'revoked' }
    Write-FerrispectorDiagnostic -Code 'DLP_BYPASS_INVALID'
    return
  }
  $deadline = $script:BypassClock.Elapsed.TotalSeconds + $remaining
  if ($script:Bypass -and $script:Bypass.Id -eq $Granted.id) {
    # El mismo permiso nunca se alarga: se conserva el plazo más corto.
    if ($deadline -lt $script:Bypass.DeadlineSeconds) { $script:Bypass.DeadlineSeconds = $deadline }
    return
  }
  if ($script:Bypass) { Stop-FerrispectorBypass -Reason 'replaced' }
  $set = @{}
  foreach ($control in $controls) { $set[[string]$control] = $true }
  $script:Bypass = @{ Id = [string]$Granted.id; Controls = $set; DeadlineSeconds = $deadline; GrantedSeconds = $remaining }
  Write-FerrispectorBypassEvent -Type 'bypass_started' -Bypass $script:Bypass
}

# Autoactualización (como un antivirus): la política ofrece en `update` un paquete más nuevo para esta
# plataforma; el agente lo descarga con su credencial, verifica el SHA-256 del ZIP y los hashes del
# manifiesto interno, instala la versión en una carpeta nueva de releases, la prueba con -Mode Check y
# solo entonces cambia config.json y la tarea programada. Después termina para que la tarea arranque la
# versión nueva. Un fallo deja intacta la instalación vigente y se reintenta a las 6 horas.
$script:UpdateRetryAt = [DateTime]::MinValue
$script:RestartForUpdate = $false
$script:UpdateRequiredFiles = @('ferrispector.ps1', 'rabbitdlp-device-control.ps1', 'rabbitdlp-quarantine.ps1', 'rabbitdlp-protect.ps1',
  'restore-quarantined-file.ps1', 'THIRD-PARTY-NOTICES.txt', 'manifest.json')

function ConvertTo-FerrispectorVersion {
  param([string] $Value)
  if ($Value -notmatch '^(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:-([0-9A-Za-z.-]{1,32}))?$') { return $null }
  return @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3], [string]$Matches[4])
}

function Compare-FerrispectorVersion {
  # >0 si A es más nueva que B; $null si alguna no es SemVer. Una versión con sufijo (-rc) es anterior.
  param([string] $A, [string] $B)
  $left = ConvertTo-FerrispectorVersion $A
  $right = ConvertTo-FerrispectorVersion $B
  if ($null -eq $left -or $null -eq $right) { return $null }
  for ($index = 0; $index -lt 3; $index++) {
    if ($left[$index] -ne $right[$index]) { return [Math]::Sign($left[$index] - $right[$index]) }
  }
  if ($left[3] -eq $right[3]) { return 0 }
  if (-not $left[3]) { return 1 }
  if (-not $right[3]) { return -1 }
  return [Math]::Sign([string]::CompareOrdinal($left[3], $right[3]))
}

function Test-FerrispectorUpdateOffer {
  param($Offer)
  if (-not $Offer -or -not $script:AgentVersion -or -not $script:AgentPlatform) { return $false }
  $newer = Compare-FerrispectorVersion ([string]$Offer.productVersion) $script:AgentVersion
  return ([string]$Offer.packageSha256 -match '^[0-9a-fA-F]{64}$' -and
    [string]$Offer.platform -eq $script:AgentPlatform -and
    [string]$Offer.downloadPath -eq '/api/dlp/agent/package' -and
    $null -ne $newer -and $newer -gt 0)
}

function Assert-FerrispectorUpdatePackage {
  # Mismas comprobaciones que el instalador antes de tocar el equipo.
  param([Parameter(Mandatory = $true)][string] $Root, [Parameter(Mandatory = $true)][string] $Version)
  $manifestPath = Join-Path $Root 'manifest.json'
  if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'UPDATE_MANIFEST_MISSING' }
  $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -ErrorAction Stop
  if ([string]$manifest.productVersion -ne $Version) { throw 'UPDATE_VERSION_MISMATCH' }
  if ([string]$manifest.platform -ne $script:AgentPlatform) { throw 'UPDATE_PLATFORM_MISMATCH' }
  if ([string]$manifest.engineVersion -notmatch '^[0-9A-Za-z.+-]{1,40}$') { throw 'UPDATE_MANIFEST_INVALID' }
  foreach ($name in $script:UpdateRequiredFiles) {
    if (-not (Test-Path -LiteralPath (Join-Path $Root $name) -PathType Leaf)) { throw 'UPDATE_FILE_MISSING' }
  }
  $checks = @(
    @('bin\yr.exe', [string]$manifest.engineBinarySha256),
    @('policy\dlp-rules.yarc', [string]$manifest.rulesSha256),
    @('policy\fingerprints.sha256', [string]$manifest.fingerprintCatalogSha256)
  )
  foreach ($check in $checks) {
    $path = Join-Path $Root $check[0]
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or $check[1] -notmatch '^[0-9a-fA-F]{64}$' -or
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $check[1].ToUpperInvariant()) {
      throw 'UPDATE_HASH_MISMATCH'
    }
  }
  if (-not (Select-String -LiteralPath (Join-Path $Root 'THIRD-PARTY-NOTICES.txt') -SimpleMatch 'YARA-X Authors' -Quiet)) {
    throw 'UPDATE_NOTICE_MISSING'
  }
  foreach ($scriptFile in Get-ChildItem -LiteralPath $Root -Filter '*.ps1' -File) {
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($scriptFile.FullName, [ref]$null, [ref]$parseErrors)
    if ($parseErrors -and $parseErrors.Count -gt 0) { throw 'UPDATE_SCRIPT_INVALID' }
  }
  return $manifest
}

function Write-FerrispectorUpdateEvent {
  param([Parameter(Mandatory = $true)][string] $Type, [string] $ToVersion, [string] $Code = '')
  $event = @{
    integration = 'b89_ferrispector'
    event_type = $Type
    endpoint = $env:COMPUTERNAME
    from_version = $script:AgentVersion
    to_version = $ToVersion
    agent_platform = $script:AgentPlatform
  }
  if ($Code) { $event['error_code'] = $Code }
  Write-FerrispectorEvent $event
}

function Set-FerrispectorTaskAction {
  # Cambia qué ejecuta la tarea. En algunos equipos Set-ScheduledTask falla: entonces se registra la
  # misma definición con la API COM del Programador. Si tampoco, el código de Windows va en el error.
  param([Parameter(Mandatory = $true)][string] $Execute, [Parameter(Mandatory = $true)][string] $Arguments, [string] $TaskName = 'RabbitDLP')
  $code = ''
  try {
    $action = New-ScheduledTaskAction -Execute $Execute -Argument $Arguments
    Set-ScheduledTask -TaskName $TaskName -Action $action -ErrorAction Stop | Out-Null
    return ''
  }
  catch {
    $code = '00000000'
    if ("$($_.FullyQualifiedErrorId) $($_.Exception.Message)" -match '0x([0-9a-fA-F]{8})') { $code = $Matches[1].ToUpperInvariant() }
  }
  try {
    $service = New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $folder = $service.GetFolder('\')
    $definition = $folder.GetTask($TaskName).Definition
    $exec = $definition.Actions.Item(1)
    $exec.Path = $Execute
    $exec.Arguments = $Arguments
    # 4 = TASK_UPDATE: solo modifica una tarea que ya existe, con su misma cuenta.
    $null = $folder.RegisterTaskDefinition($TaskName, $definition, 4, $definition.Principal.UserId, $null, $definition.Principal.LogonType)
    if ([string]$folder.GetTask($TaskName).Definition.Actions.Item(1).Arguments -ne $Arguments) { throw 'unchanged' }
    return $code
  }
  catch { throw "UPDATE_TASK_FAILED_$code" }
}

function Test-FerrispectorTaskUpdate {
  # Los agentes hasta la 1.5.3 solo informan UPDATE_TASK_FAILED. Cuando uno de ellos comprueba esta
  # versión antes de instalarla, se vuelve a registrar la tarea con la acción que ya tiene: no cambia
  # nada y deja el código de Windows en events.jsonl.
  try {
    $current = @((Get-ScheduledTask -TaskName 'RabbitDLP' -ErrorAction Stop).Actions)[0]
    $code = Set-FerrispectorTaskAction -Execute $current.Execute -Arguments $current.Arguments
    if ($code) { $code = "UPDATE_TASK_FALLBACK_$code" }
  }
  catch {
    $code = [string]$_.Exception.Message
    if ($code -notmatch '^UPDATE_[A-Z0-9_]{1,40}$') { $code = 'UPDATE_TASK_UNREADABLE' }
  }
  if ($code) {
    Write-FerrispectorEvent @{ integration = 'b89_ferrispector'; event_type = 'scan_error'; file_sha256 = ''; error_code = $code }
  }
}

function Invoke-FerrispectorUpdate {
  # $true si la versión nueva quedó instalada y el agente debe terminar para que arranque.
  param($Offer, [Parameter(Mandatory = $true)][hashtable] $Headers)
  if ($script:RestartForUpdate -or -not (Test-FerrispectorUpdateOffer $Offer) -or [DateTime]::UtcNow -lt $script:UpdateRetryAt) { return $false }
  $version = [string]$Offer.productVersion
  $sha = ([string]$Offer.packageSha256).ToLowerInvariant()
  $work = Join-Path (Join-Path $script:DataRoot 'updates') $sha.Substring(0, 16)
  $candidate = Join-Path $script:DataRoot 'config.update.json'
  $backup = Join-Path $script:DataRoot 'config.pre-update.json'
  $releasePath = $null
  $releaseCreated = $false
  $configSwitched = $false
  Write-FerrispectorUpdateEvent -Type 'update_started' -ToVersion $version
  try {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $zipPath = Join-Path $work 'package.zip'
    $uri = $script:ControlPlaneUrl.TrimEnd('/') + '/api/dlp/agent/package'
    try { Invoke-WebRequest -Uri $uri -Headers $Headers -OutFile $zipPath -UseBasicParsing -TimeoutSec 600 | Out-Null }
    catch { throw 'UPDATE_DOWNLOAD_FAILED' }
    if ((Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha) { throw 'UPDATE_SHA256_MISMATCH' }
    $stage = Join-Path $work 'package'
    Expand-Archive -LiteralPath $zipPath -DestinationPath $stage
    $manifest = Assert-FerrispectorUpdatePackage -Root $stage -Version $version
    Get-ChildItem -LiteralPath $stage -Filter '*.ps1' -File -Recurse | Unblock-File

    # Misma disposición que el instalador: releases\yara-x-<motor>-<arq>-<sha16>.
    $releasesRoot = Split-Path -Parent $script:AgentRoot
    if ((Split-Path -Leaf $releasesRoot) -ne 'releases') { throw 'UPDATE_LAYOUT_UNSUPPORTED' }
    $architecture = $script:AgentPlatform.Split('-')[1]
    $releasePath = Join-Path $releasesRoot ("yara-x-$($manifest.engineVersion)-$architecture-$($sha.Substring(0, 16))")
    if ($releasePath -eq $script:AgentRoot) { throw 'UPDATE_ALREADY_RUNNING' }
    if (-not (Test-Path -LiteralPath (Join-Path $releasePath 'manifest.json') -PathType Leaf)) {
      $staging = $releasePath + '.staging'
      if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
      if (Test-Path -LiteralPath $releasePath) { Remove-Item -LiteralPath $releasePath -Recurse -Force }
      New-Item -ItemType Directory -Path $staging -Force | Out-Null
      Copy-Item -LiteralPath (Join-Path $stage 'bin') -Destination $staging -Recurse
      Copy-Item -LiteralPath (Join-Path $stage 'policy') -Destination $staging -Recurse
      # Todos los archivos del paquete: una lista fija dejó fuera scripts nuevos (1.5.0 a 1.5.2).
      foreach ($source in Get-ChildItem -LiteralPath $stage -File) { Copy-Item -LiteralPath $source.FullName -Destination $staging }
      Move-Item -LiteralPath $staging -Destination $releasePath
      $releaseCreated = $true
    }

    $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json -ErrorAction Stop
    $config.rules_path = Join-Path $releasePath 'policy\dlp-rules.yarc'
    $config.fingerprints_path = Join-Path $releasePath 'policy\fingerprints.sha256'
    $config | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $candidate -Encoding utf8
    $powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $runner = Join-Path $releasePath 'ferrispector.ps1'
    $checkOutput = @(& $powerShell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $runner -Mode Check -ConfigPath $candidate 2>&1 | ForEach-Object { [string]$_ })
    if ($LASTEXITCODE -ne 0 -or -not ($checkOutput -match '^RABBITDLP_CHECK_OK')) { throw 'UPDATE_CHECK_FAILED' }

    Copy-Item -LiteralPath $ConfigPath -Destination $backup -Force
    Move-Item -LiteralPath $candidate -Destination $ConfigPath -Force
    $configSwitched = $true
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$runner`" -Mode Watch -ConfigPath `"$ConfigPath`""
    $null = Set-FerrispectorTaskAction -Execute $powerShell -Arguments $arguments

    Write-FerrispectorUpdateEvent -Type 'update_applied' -ToVersion $version
    # La tarea admite una sola instancia: un proceso aparte la vuelve a lanzar cuando esta termine.
    # Si no lo logra, el disparador de cada 5 minutos la arranca igual.
    Start-Process -FilePath $powerShell -WindowStyle Hidden -ArgumentList @('-NoProfile', '-NonInteractive', '-Command',
      'Start-Sleep -Seconds 20; Start-ScheduledTask -TaskName ''RabbitDLP''') | Out-Null
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    $script:RestartForUpdate = $true
    return $true
  }
  catch {
    $code = [string]$_.Exception.Message
    if ($code -notmatch '^UPDATE_[A-Z0-9_]{1,40}$') { $code = 'UPDATE_FAILED' }
    if ($configSwitched -and (Test-Path -LiteralPath $backup -PathType Leaf)) {
      try { Copy-Item -LiteralPath $backup -Destination $ConfigPath -Force } catch { }
    }
    if ($releaseCreated -and $releasePath) { Remove-Item -LiteralPath $releasePath -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    $script:UpdateRetryAt = [DateTime]::UtcNow.AddHours(6)
    Write-FerrispectorUpdateEvent -Type 'update_failed' -ToVersion $version -Code $code
    return $false
  }
}

# Files that could not be encrypted yet (copy in progress, open in Word). Every 2 s for a minute,
# then the SOC is told once, then every minute for 8 hours.
$script:ProtectRetryAlertAt = 30
$script:ProtectRetryMax = 510

function Invoke-FerrispectorFileEvent {
  param([Parameter(Mandatory = $true)][string] $Path)
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { $script:ProtectRetries.Remove($Path); return }
  $inScope = [bool](Get-RabbitDlpProtectChannel -Path $Path)
  if (-not $inScope) {
    # Fuera del cifrado al salir: exclusiones, límite de tamaño, caché y archivos en uso como siempre.
    $script:ProtectRetries.Remove($Path)
    if (Test-FerrispectorExcluded -Path $Path) { return }
    try { $null = Invoke-FerrispectorScopedFile -Item ([IO.FileInfo]::new($Path)) }
    catch {
      Write-FerrispectorEvent @{
        integration = 'b89_ferrispector'
        event_type = 'scan_error'
        file_sha256 = ''
        error_code = 'FILE_SCAN_FAILED'
      }
    }
    return
  }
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

function Get-FerrispectorCompiledRuleIds {
  # manifest.json compiledRuleIds is authoritative. Without it, this is a package from
  # before validator rules: the starter policy is present and import-"dlp" rules are not.
  if ($script:CompiledRuleIds) { return $script:CompiledRuleIds }
  $ids = @{}
  $fromManifest = $false
  try {
    $installed = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'manifest.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($null -ne $installed.compiledRuleIds) {
      $fromManifest = $true
      foreach ($id in @($installed.compiledRuleIds)) {
        if ($id) { $ids[[string]$id] = $true }
      }
    }
  }
  catch { }
  if (-not $fromManifest) {
    foreach ($id in @(
        'B89_CRED_PRIVATE_KEY_PEM', 'B89_CRED_GITHUB_TOKEN', 'B89_CRED_SLACK_TOKEN',
        'B89_CRED_GOOGLE_API_KEY', 'B89_CRED_AZURE_STORAGE_KEY', 'B89_CRED_OPENAI_API_KEY',
        'B89_CRED_AWS_ACCESS_KEY_PAIR', 'B89_SECRET_DATABASE_CONNECTION',
        'B89_SECRET_CREDENTIAL_ASSIGNMENT', 'B89_PII_PERU_DNI_CONTEXTUAL',
        'B89_PII_PERU_RUC_CONTEXTUAL', 'B89_PII_EIGHT_DIGITS', 'B89_SECRET_SHORT_PASSWORD'
      )) { $ids[$id] = $true }
  }
  $script:CompiledRuleIds = $ids
  return $ids
}

function Set-FerrispectorPolicyState {
  param(
    # AllowEmptyCollection: the default policy has no fingerprints (and may have no content rules).
    # Without it PowerShell refused to bind the empty array, every sync threw, the endpoint never
    # acknowledged and RemotePolicyReady stayed false, so no file was ever scanned.
    [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]] $EnabledRuleIds,
    [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]] $Fingerprints,
    [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]] $TextFingerprints,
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
    'B89_PII_PERU_RUC_CONTEXTUAL', 'B89_PII_EIGHT_DIGITS', 'B89_SECRET_SHORT_PASSWORD',
    'B89_CRED_AWS_ACCESS_KEY_ID', 'B89_PII_PAYMENT_CARD_LUHN', 'B89_PII_PERU_RUC_VALID'
  )
  if ($EnabledRuleIds.Count -gt $knownRules.Count -or @($EnabledRuleIds | Where-Object { $_ -notin $knownRules }).Count -gt 0) {
    throw 'The DLP policy contains an unsupported rule ID.'
  }
  if ($Fingerprints.Count -gt 100000 -or @($Fingerprints | Where-Object { $_ -notmatch '^[0-9a-fA-F]{64}$' }).Count -gt 0) {
    throw 'The DLP policy fingerprint catalog is invalid or too large.'
  }
  if ($TextFingerprints.Count -gt 100000 -or @($TextFingerprints | Where-Object { $_ -notmatch '^text-v1:[0-9a-fA-F]{64}$' }).Count -gt 0) {
    throw 'The DLP policy text fingerprint catalog is invalid or too large.'
  }
  $script:EnabledRuleIds = @{}
  foreach ($ruleId in $EnabledRuleIds) { $script:EnabledRuleIds[[string]$ruleId] = $true }
  $script:FingerprintSet = @{}
  foreach ($hash in $Fingerprints) { $script:FingerprintSet[[string]$hash.ToLowerInvariant()] = $true }
  $script:TextFingerprintSet = @{}
  foreach ($value in $TextFingerprints) {
    $script:TextFingerprintSet[('text-v1:' + $value.Substring(8).ToLowerInvariant())] = $true
  }
  $script:QuarantineExactFingerprints = $QuarantineExactFingerprints
  $script:UsbControlPolicy = $UsbControl
  $script:PolicyRevision = $Revision
  $script:PolicyVersion = $Version
  $canonical = @($script:RulesHash, $script:PolicyVersion, ($EnabledRuleIds | Sort-Object), ($Fingerprints | Sort-Object)) -join "`n"
  if ($script:TextFingerprintSet.Count -gt 0) {
    $canonical += "`n" + ((@('text-v1') + @($script:TextFingerprintSet.Keys | Sort-Object)) -join "`n")
  }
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
    $previous = @($script:ProtectEgressRoots)
    $script:ProtectEgressRoots = @()
    if ($script:Protection.ready) {
      $script:ProtectEgressRoots = @($settings.egress_roots | Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath([string]$_) } | Select-Object -Unique)
    }
    if ($Mode -ne 'Watch') { return }
    # A folder removed from the policy stops being watched at once (unless it is also a scope root).
    $scopeRoots = if ($null -ne $script:WatchRoots) { @(Get-FerrispectorScopeRoots) } else { @() }
    $dropped = @($previous | Where-Object { $_ -notin $script:ProtectEgressRoots -and $_ -notin $scopeRoots })
    $script:WatchRoots = @(@($script:WatchRoots | Where-Object { $_ -and $_ -notin $dropped }) + @($script:ProtectEgressRoots) | Select-Object -Unique)
    foreach ($root in @($dropped | Where-Object { $script:AttachedRoots.ContainsKey($_) })) {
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
  # Antes de cualquier llamada de red: sin conexión el permiso vence igual.
  Invoke-FerrispectorBypassExpiry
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
    $script:RabbitDlpValidatedRules = @('B89_CRED_AWS_ACCESS_KEY_ID', 'B89_PII_PAYMENT_CARD_LUHN', 'B89_PII_PERU_RUC_VALID')
    $allowedExtended = @('B89_PII_EIGHT_DIGITS') + $script:RabbitDlpValidatedRules
    if (@($extended | Where-Object { $_ -notin $allowedExtended }).Count) { throw 'Unsupported extended policy rule.' }
    $detectOnly = @($policy.detectOnlyRuleIds | Where-Object { $null -ne $_ })
    if (@($detectOnly | Where-Object { $_ -notin $script:RabbitDlpDetectOnlyRules }).Count) { throw 'Unsupported detect-only policy rule.' }
    $compiled = Get-FerrispectorCompiledRuleIds
    $requested = @(@($policy.enabledRuleIds) + $extended + $detectOnly)
    # Enabled in the console but not compiled into this package: keep the rest of the policy.
    $applied = @($requested | Where-Object { $compiled.ContainsKey([string]$_) } | Select-Object -Unique)
    $absent = @($requested | Where-Object { -not $compiled.ContainsKey([string]$_) } | Sort-Object -Unique)
    $absentKey = $absent -join ','
    if ($absentKey -and $absentKey -ne $script:LastUnavailableRules) {
      Write-FerrispectorDiagnostic -Code 'RULE_NOT_COMPILED'
    }
    $script:LastUnavailableRules = $absentKey
    $script:UnavailableRuleIds = $absent
    $textFingerprints = Get-FerrispectorOptionalPolicyList -Policy $policy -Name 'fingerprintsTextV1'
    if ($null -ne $textFingerprints) {
      if ($textFingerprints.Count -gt 100000 -or @($textFingerprints | Where-Object { [string]$_ -notmatch '^text-v1:[0-9a-fA-F]{64}$' }).Count -gt 0) {
        throw 'DLP policy response has an unsupported format.'
      }
    }
    $previousText = (@($script:TextFingerprintSet.Keys) | Sort-Object) -join "`n"
    $appliedText = Get-FerrispectorAppliedTextFingerprints -PolicyList $textFingerprints
    Set-FerrispectorPolicyState -EnabledRuleIds $applied -Fingerprints $policy.fingerprintsSha256 `
      -TextFingerprints $appliedText `
      -QuarantineExactFingerprints $policy.quarantineExactFingerprints -UsbControl $policy.usbControl `
      -Revision $revision -Version $policy.policyVersion
    $currentText = (@($script:TextFingerprintSet.Keys) | Sort-Object) -join "`n"
    $textChanged = $previousText -cne $currentText
    # Contención en zonas de salida (una API anterior no envía el campo: apagada).
    $egress = $null
    if ($policy.PSObject.Properties.Name -contains 'egressControl') { $egress = $policy.egressControl }
    $wasEgress = $script:EgressControl.enabled
    $script:EgressControl = @{
      enabled = [bool]($egress -and $egress.enabled -is [bool] -and $egress.enabled)
      # Una zona que este agente no conoce se ignora (no invalida la política).
      zones = @($egress.zones | Where-Object { $_ -in @('usb', 'cloud', 'clipboard') })
      action = if ($egress -and $egress.action -eq 'alert') { 'alert' } else { 'quarantine' }
    }
    if ($script:EgressControl.enabled -and -not $wasEgress) { $script:EgressActivated = $true }
    # Nombre de cada documento protegido (la consola lo guarda junto a su huella).
    $script:FingerprintNames = @{}
    if ($policy.PSObject.Properties.Name -contains 'fingerprintNames' -and $policy.fingerprintNames) {
      foreach ($entry in $policy.fingerprintNames.PSObject.Properties) {
        $hash = ([string]$entry.Name).ToLowerInvariant()
        if ($hash -match '^[0-9a-f]{64}$' -and $script:FingerprintSet.ContainsKey($hash)) {
          $script:FingerprintNames[$hash] = (([string]$entry.Value) -replace '[\x00-\x1F\x7F]', '')
        }
      }
    }
    Publish-FerrispectorClipboardGuard
    try { Sync-FerrispectorClipboardTask } catch { Write-FerrispectorDiagnostic -Code 'CLIPBOARD_GUARD_TASK_FAILED' -ErrorRecord $_ }
    # Permiso temporal de este equipo (una API anterior no envía el campo: sin permiso).
    $grantedBypass = $null
    if ($policy.PSObject.Properties.Name -contains 'bypass') { $grantedBypass = $policy.bypass }
    Update-FerrispectorBypass -Granted $grantedBypass
    try {
      $script:UsbControlStatus = Set-RabbitDlpUsbPolicy -Policy (Get-FerrispectorEffectiveUsbPolicy) -DataRoot $script:DataRoot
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
    if ($null -ne $textFingerprints) {
      Write-FerrispectorTextFingerprintCatalog -Values @($script:TextFingerprintSet.Keys) -Revision $script:PolicyRevision
    }

    # Rescan before the ack: if the ack fails, the next sync no longer sees a revision change.
    if (($policyChanged -or $textChanged) -and $script:LastScanned -and $script:LastScanned.Count -gt 0) {
      $script:LastScanned.Clear()
      $script:PolicyRescanNeeded = $true
    }
    $script:RemotePolicyReady = $true
    if ($policyChanged -or -not (Test-Path -LiteralPath $script:PolicyCachePath)) {
      # Applied at the next start, so that a restart without network does not leave the endpoint
      # without detection or encryption until the console is reachable again.
      $cached = @{
        revision = $revision; policyVersion = $policy.policyVersion
        enabledRuleIds = @($applied)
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
    # The eight-digit acknowledgement stays a one-element list: the API confirms that
    # rule only when the field is exactly that id. Validator rules use their own field.
    # An enabled id missing from the package is unavailable, not applied.
    $appliedExtended = @($extended | Where-Object { $_ -eq 'B89_PII_EIGHT_DIGITS' -and $compiled.ContainsKey([string]$_) })
    if ($appliedExtended.Count) { $ackBody['extendedAppliedRuleIds'] = @($appliedExtended) }
    $appliedValidated = @($requested | Where-Object { $_ -in $script:RabbitDlpValidatedRules -and $compiled.ContainsKey([string]$_) } | Sort-Object -Unique)
    if ($appliedValidated.Count) { $ackBody['validatedAppliedRuleIds'] = @($appliedValidated) }
    if ($absent.Count) { $ackBody['unavailableRuleIds'] = @($absent) }
    if ($detectOnly.Count) { $ackBody['detectOnlyAppliedRuleIds'] = $detectOnly }
    if ($null -ne $textFingerprints) { $ackBody['textFingerprintsApplied'] = [int]$script:TextFingerprintSet.Count }
    $ackBody['egressProtection'] = $script:ProtectionStatus
    if ($script:LastScanSummary) { $ackBody['scanSummary'] = $script:LastScanSummary }
    if ($script:Bypass -and $script:BypassClock.Elapsed.TotalSeconds -lt $script:Bypass.DeadlineSeconds) {
      $ackBody['bypass'] = @{ id = $script:Bypass.Id; status = 'active' }
    }
    $ackBody = $ackBody | ConvertTo-Json -Compress -Depth 6
    Invoke-RestMethod -Method Post -Uri $ackUri -Headers $headers -ContentType 'application/json' -Body $ackBody -TimeoutSec 20 | Out-Null
    $script:LastPolicySyncAt = [DateTime]::UtcNow
    # Después del acuse: una API anterior no envía `update`.
    if ($policy.PSObject.Properties.Name -contains 'update' -and $policy.update) {
      [void](Invoke-FerrispectorUpdate -Offer $policy.update -Headers $headers)
    }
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

# --- Alcance de inspección (docs/33) ---------------------------------------------------------
# `folders`: solo las carpetas aprobadas (instalaciones anteriores). `fixed-volumes`: los volúmenes
# locales fijos NTFS/ReFS (no extraíbles, no USB, no de red), menos las exclusiones explícitas del
# sistema, los programas, los perfiles técnicos y las cachés. Nunca se sigue un enlace ni un
# punto de unión, ni se leen marcadores de nube sin contenido local (forzaría su descarga).
$script:CloudOfflineAttributes = 0x00001000 -bor 0x00040000 -bor 0x00400000
# Windows PowerShell 5.1 does not report LinkType reliably for raw DirectoryInfo objects (it is
# empty even for C:\Documents and Settings), so the reparse tag comes from FindFirstFileW.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class B89ReparseTag
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FindData
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created;
        public System.Runtime.InteropServices.ComTypes.FILETIME Accessed;
        public System.Runtime.InteropServices.ComTypes.FILETIME Written;
        public uint SizeHigh;
        public uint SizeLow;
        public uint Reserved0;
        public uint Reserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string ShortName;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstFileW(string name, out FindData data);

    [DllImport("kernel32.dll")]
    private static extern bool FindClose(IntPtr handle);

    public static uint Get(string path)
    {
        FindData data;
        var target = path.StartsWith(@"\\") ? path : @"\\?\" + path;
        var handle = FindFirstFileW(target, out data);
        if (handle == new IntPtr(-1)) return 0;
        FindClose(handle);
        return (data.Attributes & 0x400) != 0 ? data.Reserved0 : 0;
    }

    /// Cloud Files (OneDrive and other sync providers): IO_REPARSE_TAG_CLOUD_* = 0x9000x01A.
    public static bool IsCloud(string path)
    {
        return (Get(path) & 0xF000FFFF) == 0x9000001A;
    }
}
'@

function Test-FerrispectorUsbVolume {
  param([Parameter(Mandatory = $true)][string] $DriveLetter)
  if (-not (Get-Command -Name 'Get-Partition' -ErrorAction SilentlyContinue)) { return $false }
  try {
    $disk = Get-Partition -DriveLetter $DriveLetter -ErrorAction Stop | Get-Disk -ErrorAction Stop
    return ([string]$disk.BusType -in @('USB', 'SD', 'MMC', '1394'))
  }
  catch { return $false }
}

function Get-FerrispectorFixedVolumes {
  $approved = @()
  if ($script:FerrispectorConfig -and $script:FerrispectorConfig.approved_volumes) {
    $approved = @($script:FerrispectorConfig.approved_volumes | ForEach-Object { ([string]$_).TrimEnd('\').ToUpperInvariant() + '\' })
  }
  $volumes = [Collections.Generic.List[string]]::new()
  foreach ($drive in [IO.DriveInfo]::GetDrives()) {
    try {
      if ($drive.DriveType -ne [IO.DriveType]::Fixed -or -not $drive.IsReady) { continue }
      if ([string]$drive.DriveFormat -notin @('NTFS', 'ReFS')) { continue }
      $root = $drive.RootDirectory.FullName.ToUpperInvariant()
      if ($approved.Count -gt 0 -and $approved -notcontains $root) { continue }
      if (Test-FerrispectorUsbVolume -DriveLetter $root.Substring(0, 1)) { continue }
      $volumes.Add($root)
    }
    catch { }
  }
  return $volumes.ToArray()
}

function Get-FerrispectorScopeRoots {
  # Callers wrap the result in @(): one root must still be an array.
  if ($script:ScopeMode -eq 'fixed-volumes') { return @(Get-FerrispectorFixedVolumes) }
  return @($script:FerrispectorConfig.watch_roots | ForEach-Object { [IO.Path]::GetFullPath([string]$_) } | Select-Object -Unique)
}

function New-FerrispectorExclusionPattern {
  # Prefijos explícitos (sin rutas de red) más, en volúmenes fijos, las exclusiones integradas.
  $prefixes = [Collections.Generic.List[string]]::new()
  if ($script:ScopeMode -eq 'fixed-volumes') {
    foreach ($value in @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:ProgramData)) {
      if ($value) { $prefixes.Add([string]$value) }
    }
  }
  if ($script:DataRoot) { $prefixes.Add([string]$script:DataRoot) }
  foreach ($value in @($script:FerrispectorConfig.exclude_paths)) {
    $text = [string]$value
    if ($text -and -not $text.StartsWith('\\') -and [IO.Path]::IsPathRooted($text)) { $prefixes.Add($text) }
  }
  $alternatives = [Collections.Generic.List[string]]::new()
  foreach ($prefix in ($prefixes | Select-Object -Unique)) {
    try { $full = [IO.Path]::GetFullPath($prefix).TrimEnd('\') } catch { continue }
    $alternatives.Add('^' + [regex]::Escape($full) + '(?:\\|$)')
  }
  $builtIn = @()
  if ($script:ScopeMode -eq 'fixed-volumes') {
    $builtIn = @(
      '^[A-Za-z]:\\(?:\$Recycle\.Bin|System Volume Information|Recovery|\$WinREAgent|\$SysReset|\$Windows\.~BT|\$Windows\.~WS|\$GetCurrent|Windows\.old|PerfLogs|Config\.Msi|MSOCache|OneDriveTemp)(?:\\|$)',
      '^[A-Za-z]:\\(?:pagefile|hiberfil|swapfile)\.sys$',
      '^[A-Za-z]:\\Users\\(?:Default|Default User|All Users)(?:\\|$)',
      '^[A-Za-z]:\\Users\\[^\\]+\\(?:AppData|\.cache|NTUSER\.DAT[^\\]*|ntuser\.[^\\]*)(?:\\|$)',
      '\\(?:node_modules|__pycache__|\.venv)(?:\\|$)'
    )
  }
  foreach ($pattern in $builtIn) { $alternatives.Add($pattern) }
  $script:ExclusionCount = $alternatives.Count
  if ($alternatives.Count -eq 0) { return $null }
  return [regex]::new(($alternatives -join '|'), [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant, Compiled')
}

function Test-FerrispectorExcluded {
  param([Parameter(Mandatory = $true)][string] $Path)
  return [bool]($script:ExclusionPattern -and $script:ExclusionPattern.IsMatch($Path))
}

function Invoke-FerrispectorScopedFile {
  # One file inside the scope: exclusions, cloud placeholders, size limit, cache, then the scan.
  # Returns the outcome for the cycle summary.
  param([Parameter(Mandatory = $true)][IO.FileInfo] $Item)
  if ($script:ControlPlaneUrl -and ([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge $script:PolicyPollSeconds) {
    Sync-FerrispectorPolicy
  }
  $path = $Item.FullName
  if (([int]$Item.Attributes -band $script:CloudOfflineAttributes) -ne 0) { return 'offline' }
  if (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return 'reparse_point' }
  if ($Item.Length -gt (Get-FerrispectorLimit 'max_file_bytes')) { return 'too_large' }
  $signature = "$($Item.Length):$($Item.LastWriteTimeUtc.Ticks)"
  if ($script:LastScanned[$path] -eq $signature) { return 'cache_hit' }
  try {
    Invoke-FerrispectorScan -Path $path
    $script:LastScanned[$path] = $signature
    return $script:LastScanOutcome
  }
  catch [System.UnauthorizedAccessException], [System.IO.IOException] {
    # En uso por otro programa (Outlook, el registro del usuario…) o sin permiso de lectura: en un
    # disco completo hay miles y no son fallos. Se cuentan en la cobertura, sin un evento por archivo
    # (antes disparaban cientos de alertas 101115/101116).
    return 'locked'
  }
  catch {
    Write-FerrispectorEvent @{
      integration = 'b89_ferrispector'
      event_type = 'scan_error'
      file_sha256 = ''
      error_code = 'FILE_SCAN_FAILED'
    }
    return 'failed'
  }
}

function Invoke-FerrispectorReconciliation {
  # A full pass over the scope is one scan cycle for the summary (rules 101123-101124).
  # Event-driven scans between passes keep producing their own match/scan_error events.
  $trigger = 'periodic'
  if ($script:ScanCycles -eq 0) { $trigger = 'startup' }
  elseif ($script:NextScanTrigger) { $trigger = $script:NextScanTrigger }
  elseif ($script:PolicyRescanNeeded) { $trigger = 'policy-change' }
  $script:NextScanTrigger = $null
  $script:ScanCycles++
  # Volumes can appear or disappear between passes (a fixed disk added, a volume taken offline).
  if ($script:ScopeMode -eq 'fixed-volumes') { $script:WatchRoots = @(@(Get-FerrispectorScopeRoots) + @($script:ProtectEgressRoots) | Select-Object -Unique) }
  $scan = New-FerrispectorScan -Trigger $trigger
  $budget = Get-FerrispectorLimit 'max_files_per_cycle'
  $pause = [int](Get-FerrispectorLimit 'file_pause_ms')
  foreach ($root in $script:WatchRoots) {
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { $scan.roots_inaccessible++; continue }
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($root)
    while ($pending.Count -gt 0) {
      $directory = $pending.Pop()
      try { $entries = [IO.DirectoryInfo]::new($directory).GetFileSystemInfos() }
      catch {
        # Unreadable folders are counted; their names are never logged.
        $scan.directories_inaccessible++
        continue
      }
      foreach ($entry in $entries) {
        if (Test-FerrispectorExcluded -Path $entry.FullName) {
          if ($entry -is [IO.DirectoryInfo]) { $scan.directories_excluded++ }
          continue
        }
        if ($entry -is [IO.DirectoryInfo]) {
          # Junctions, symbolic links and any other reparse point are never followed; only
          # cloud-synced folders (OneDrive and similar) are walked.
          if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -and
              -not [B89ReparseTag]::IsCloud($entry.FullName)) {
            Add-FerrispectorScanOutcome $scan 'reparse_point'
            continue
          }
          $pending.Push($entry.FullName)
          continue
        }
        $outcome = Invoke-FerrispectorScopedFile -Item $entry
        # Versión nueva instalada durante la pasada: se deja aquí; la nueva hace la suya al arrancar.
        if ($script:RestartForUpdate) { return }
        Add-FerrispectorScanOutcome $scan $outcome
        if ($outcome -eq 'examined' -or $outcome -eq 'failed') {
          $budget--
          if ($pause -gt 0) { Start-Sleep -Milliseconds $pause }
          if ($budget -le 0) { $scan.truncated = $true; break }
        }
      }
      if ($scan.truncated) { break }
    }
    if ($scan.truncated) { break }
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
$script:AgentRoot = $PSScriptRoot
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
$script:ScopeMode = if ([string]$config.scope_mode -eq 'fixed-volumes') { 'fixed-volumes' } else { 'folders' }
$script:ExclusionCount = 0
$script:ExclusionPattern = New-FerrispectorExclusionPattern
$script:RulesHash = (Get-FileHash -LiteralPath $script:RulesPath -Algorithm SHA256).Hash.ToLowerInvariant()
$script:ControlPlaneUrl = [string]$config.control_plane_url
$script:AgentToken = [string]$config.agent_credential
$script:LastPolicySyncAt = [DateTime]::MinValue
$script:PolicyPollSeconds = 5
$script:LastPolicyAttemptAt = [DateTime]::MinValue
$script:LastUnavailableRules = ''
$script:UnavailableRuleIds = @()
$script:CompiledRuleIds = $null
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
$script:TextFingerprintCatalogPath = Join-Path (Split-Path -Parent $script:FingerprintCatalogPath) 'fingerprints-text-v1.txt'
$script:TextFingerprintSet = Read-FerrispectorTextFingerprints -Path $script:TextFingerprintCatalogPath
if (-not $script:ControlPlaneUrl) {
  Set-FerrispectorPolicyState -EnabledRuleIds @($script:EnabledRuleIds.Keys) `
    -Fingerprints @($script:FingerprintSet.Keys) -TextFingerprints @($script:TextFingerprintSet.Keys) `
    -QuarantineExactFingerprints $false `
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
      -TextFingerprints @($script:TextFingerprintSet.Keys) `
      -QuarantineExactFingerprints $cached.quarantineExactFingerprints -UsbControl $cached.usbControl `
      -Revision $cached.revision -Version $cached.policyVersion
    $script:ConsoleProtection = $cached.egressProtection
    $script:RemotePolicyReady = $true
  }
  catch { }
}
$script:ProtectionKey = $null
$script:Protection = $null
$script:ProtectEgressRoots = @()
$script:WatchRoots = $null
$script:LoopReady = $false
$script:AttachedRoots = @{}
Update-FerrispectorProtection
# Text left behind by a previous run that was stopped in the middle of a scan.
Get-ChildItem -LiteralPath (Join-Path $script:DataRoot 'extract') -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

# Check: the same start-up validation as Watch (config, engine, rules, catalog, event folder)
# without watching. The installer and the diagnostic run it to report the real error instead of
# a bare scheduled-task result.
if ($Mode -eq 'Check') {
  if ($script:ScopeMode -eq 'fixed-volumes') {
    $volumes = @(Get-FerrispectorFixedVolumes)
    if ($volumes.Count -eq 0) { throw 'No se encontró ningún volumen local fijo NTFS o ReFS para inspeccionar.' }
    $missingRoots = @()
  }
  else {
    $missingRoots = @($config.watch_roots | Where-Object { -not (Test-Path -LiteralPath ([string]$_) -PathType Container) })
    if (@($config.watch_roots).Count -eq 0) { throw 'At least one explicitly approved watch root is required.' }
    $volumes = @()
  }
  & $script:YaraPath --version *> $null
  if ($LASTEXITCODE -ne 0) { throw "The YARA-X engine did not run (exit code $LASTEXITCODE)." }
  if ($script:Protection.code) { throw "RabbitDLP file encryption is enabled but not usable ($($script:Protection.code))." }
  if ((Split-Path -Leaf $ConfigPath) -eq 'config.update.json') { Test-FerrispectorTaskUpdate }
  Write-Output ('RABBITDLP_CHECK_OK roots_missing={0} scope={1} volumes={2}' -f $missingRoots.Count, $script:ScopeMode, $volumes.Count)
  exit 0
}

if ($Mode -eq 'Scan') {
  if (-not $ScanPath) { throw 'ScanPath is required in Scan mode.' }
  Invoke-FerrispectorScan -Path $ScanPath
  exit 0
}

$roots = @(Get-FerrispectorScopeRoots)
if ($roots.Count -eq 0 -and $script:ScopeMode -ne 'fixed-volumes') { throw 'At least one explicitly approved watch root is required.' }
$script:WatchRoots = @(@($roots) + @($script:ProtectEgressRoots) | Select-Object -Unique)
if ($script:ScopeMode -eq 'fixed-volumes') {
  # Whole-volume inspection must not compete with the user's work; yr.exe inherits the class.
  try { [Diagnostics.Process]::GetCurrentProcess().PriorityClass = [Diagnostics.ProcessPriorityClass]::BelowNormal } catch { }
}
$script:LastScanned = @{}
$script:EventScanned = @{}
$script:ProtectRetries = @{}
$script:ReconcileSentinel = '__B89_FERRISPECTOR_RECONCILE__'
$reconcileMinutes = 60
if ($config.reconcile_interval_minutes -is [int] -and $config.reconcile_interval_minutes -ge 5 -and $config.reconcile_interval_minutes -le 1440) {
  $reconcileMinutes = [int]$config.reconcile_interval_minutes
}
$script:Pending = [System.Collections.Concurrent.BlockingCollection[string]]::new(1000)
$script:WatcherData = @{ Queue = $script:Pending; Exclude = $script:ExclusionPattern }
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
        $subscription = Register-ObjectEvent -InputObject $watcher -EventName $eventName -SourceIdentifier $identifier -MessageData $script:WatcherData -Action {
          $eventPath = $Event.SourceEventArgs.FullPath
          $data = $Event.MessageData
          # Excluded paths (system, programs, caches) never enter the queue: a watcher on a whole
          # volume sees constant noise there.
          if ($data.Exclude -and $data.Exclude.IsMatch($eventPath)) { return }
          try {
            if (-not $data.Queue.TryAdd($eventPath, 250)) { $null = $data.Queue.TryAdd('__B89_FERRISPECTOR_RECONCILE__', 250) }
          } catch { }
        }
        $script:Subscriptions.Add($subscription)
      }
      $identifier = 'Ferrispector-' + [guid]::NewGuid().ToString('N')
      $subscription = Register-ObjectEvent -InputObject $watcher -EventName Error -SourceIdentifier $identifier -MessageData $script:WatcherData -Action {
        try { $null = $Event.MessageData.Queue.TryAdd('__B89_FERRISPECTOR_RECONCILE__', 1000) } catch { }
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
        try {
          if (-not $Event.MessageData.TryAdd($Event.SourceEventArgs.FullPath, 250)) {
            $null = $Event.MessageData.TryAdd('__B89_FERRISPECTOR_USBERR__' + $Event.Sender.Path, 250)
          }
        } catch { }
      }
      $identifiers += $identifier
    }
    $identifier = 'Ferrispector-' + [guid]::NewGuid().ToString('N')
    $null = Register-ObjectEvent -InputObject $watcher -EventName Error -SourceIdentifier $identifier -MessageData $script:Pending -Action {
      try { $null = $Event.MessageData.TryAdd('__B89_FERRISPECTOR_USBERR__' + $Event.Sender.Path, 1000) } catch { }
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
  try { Invoke-FerrispectorRemovableScan -DriveName $DriveName } catch { }
}

function Get-FerrispectorUsbPolicyLabel {
  $policy = $script:UsbControlPolicy
  if ($policy -and $policy.enabled -and (Test-FerrispectorBypass -Control 'usb')) { return 'bypass' }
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
  if (-not $script:RestartForUpdate) { Invoke-FerrispectorReconciliation }
  $lastReconciliation = [DateTime]::UtcNow
  $script:PolicyRescanNeeded = $false
  $lastProtectionCheck = [DateTime]::UtcNow
  $script:EgressActivated = $script:EgressControl.enabled
  while ($true) {
    if ($script:EgressActivated) {
      $script:EgressActivated = $false
      try {
        if ($script:ScopeMode -ne 'fixed-volumes' -and 'cloud' -in @($script:EgressControl.zones)) {
          $cloudRoots = @(Get-FerrispectorCloudRoots | Where-Object { $script:WatchRoots -notcontains $_ })
          if ($cloudRoots.Count) { $script:WatchRoots = @($script:WatchRoots) + $cloudRoots; Connect-FerrispectorWatchers; $script:PolicyRescanNeeded = $true }
        }
        foreach ($drive in [IO.DriveInfo]::GetDrives()) {
          if ($drive.DriveType -eq [IO.DriveType]::Removable -and $drive.IsReady) { Invoke-FerrispectorRemovableScan -DriveName $drive.Name }
        }
      }
      catch { }
    }
    # Versión nueva instalada: termina para que la tarea programada arranque la nueva.
    if ($script:RestartForUpdate) { break }
    Invoke-FerrispectorRetries
    if (([DateTime]::UtcNow - $lastProtectionCheck).TotalSeconds -ge 60) {
      Update-FerrispectorProtection
      $lastProtectionCheck = [DateTime]::UtcNow
    }
    $path = $null
    Invoke-FerrispectorBypassExpiry
    if (-not $script:Pending.TryTake([ref]$path, 1000)) {
      if (([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge $script:PolicyPollSeconds) { Sync-FerrispectorPolicy }
      try {
        Invoke-FerrispectorClipboardSpool
        if ($script:ProtectedPathsDirty -and ([DateTime]::UtcNow - $script:LastGuardPublishAt).TotalSeconds -ge 5) { Publish-FerrispectorClipboardGuard }
      }
      catch { }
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
      if (([DateTime]::UtcNow - $script:LastPolicyAttemptAt).TotalSeconds -ge $script:PolicyPollSeconds) { Sync-FerrispectorPolicy }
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
