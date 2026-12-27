# Offline regression tests for install-windows-endpoint.ps1. Needs no administrator rights and changes
# nothing outside a temporary directory: it loads the installer's functions without running it.
#   powershell -NoProfile -ExecutionPolicy Bypass -File infra/wazuh/endpoint/tests/test-windows-installer-connectivity.ps1
$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot '..\ferrispector\install-windows-endpoint.ps1'
$errors = $null; $tokens = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path $installer).Path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw "Installer syntax: $($errors[0].Message)" }
foreach ($definition in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
  . ([scriptblock]::Create($definition.Extent.Text))
}
$script:Failures = 0
function Assert-Match([string]$Name, [string]$Actual, [string]$Pattern) {
  if ($Actual -match $Pattern) { "ok   $Name" } else { $script:Failures++; "FAIL $Name -> $Actual" }
}
function Get-Failure([scriptblock]$Action) { try { & $Action | Out-Null; 'no error' } catch { $_.Exception.Message } }

# Localized Windows: the ACL must work whatever the Administrators group is called.
$work = Join-Path ([IO.Path]::GetTempPath()) ('rabbitdlp-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
  $secret = Join-Path $work 'authd.pass'
  [IO.File]::WriteAllText($secret, 'x')
  # An explicit entry for the current user must not survive (icacls /inheritance:r kept it).
  & icacls.exe $secret /grant ('*{0}:F' -f [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) | Out-Null
  Assert-Match 'ACL by SID' (Get-Failure { Set-PrivateAcl -Path $secret }) '^no error$'
  $sids = @((Get-Acl -LiteralPath $secret).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object)
  Assert-Match 'ACL only SYSTEM and Administrators' ($sids -join ',') '^S-1-5-18,S-1-5-32-544$'
}
finally {
  # The test user is locked out by design; as owner it can restore the inherited ACL to clean up.
  & icacls.exe $work /reset /T /C | Out-Null
  Remove-Item -LiteralPath $work -Recurse -Force
}

# Messages copied from agent-auth 4.14.11 against a 4.14.8 manager.
$WazuhAgentName = 'PC-1'; $WazuhAgentGroup = 'ventas'
Assert-Match 'bad password' (Get-WazuhEnrollmentFailure -ExitCode 1 -Output 'ERROR: Invalid password. Unable to add agent (from manager)') 'contraseña'
Assert-Match 'bad group' (Get-WazuhEnrollmentFailure -ExitCode 1 -Output 'ERROR: Invalid group: ventas. Unable to add agent (from manager)') 'grupo Wazuh «ventas»'
Assert-Match 'duplicate' (Get-WazuhEnrollmentFailure -ExitCode 1 -Output 'ERROR: Duplicate agent name: PC-1. Unable to add agent (from manager)') 'Ya existe'
Assert-Match 'closed port' (Get-WazuhEnrollmentFailure -ExitCode 1 -Output "ERROR: (1208): Unable to connect to enrollment service at '[x]:1515'") 'TCP 1515'

# A pending agent gets the corrected address; an ambiguous file is never rewritten.
Assert-Match 'address fixed' (Get-WazuhConfigWithManager -Configuration '<server><address>viejo</address></server>' -AgentManager 'nuevo') '^<server><address>nuevo</address></server>$'
Assert-Match 'two addresses' (Get-Failure { Get-WazuhConfigWithManager -Configuration '<address>a</address><address>b</address>' -AgentManager 'c' }) 'única'

# The console address in the Wazuh field: suggest the agents host only when it really answers.
function Test-RabbitDlpTcpPort { param($HostName, $Port, $TimeoutMilliseconds) $HostName -eq 'agents.consola.example' }
Assert-Match 'suggests agents host' (Get-Failure { Assert-RabbitDlpWazuhReachable -AgentManager 'consola.example' -ConsoleUrl 'https://consola.example' }) 'agents\.consola\.example» sí responde'
Assert-Match 'no false suggestion' (Get-Failure { Assert-RabbitDlpWazuhReachable -AgentManager 'otra.example' -ConsoleUrl 'https://otra.example' }) 'firewall'
Assert-Match 'reachable' (Get-Failure { Assert-RabbitDlpWazuhReachable -AgentManager 'agents.consola.example' }) '^no error$'

# PowerShell 5.1: the pattern the installer uses must see exit code 0 as success.
$auth = ($ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-WazuhAgentEnrollment' }, $true)).Extent.Text
Assert-Match 'exit code handle' $auth '(?s)\$null = \$process\.Handle.*WaitForExit'

if ($script:Failures) { Write-Output "$($script:Failures) failed"; exit 1 }
Write-Output 'all passed'
