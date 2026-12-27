<#
.SYNOPSIS
  Reglas de correo que detectan o bloquean credenciales enviadas fuera de la empresa.
.DESCRIPTION
  Usa solo reglas de transporte de Exchange Online con patrones de texto. No usa Purview DLP, así que
  sirve con Business Standard, Business Premium, E3 y E5. Abre antes la sesión con
  Connect-ExchangeOnline (rol «Transport Rules» o administrador de Exchange).

    Status  muestra las reglas. No cambia nada. Es el modo por defecto.
    Audit   crea o actualiza las reglas: el correo sale y el buzón del SOC recibe un informe.
    Block   además rechaza el correo con credenciales reconocibles y avisa a quien lo envió.
    Remove  elimina solo las reglas de este script.

  Las contraseñas cortas nunca bloquean: ese patrón puede acertar por error.
.EXAMPLE
  ./set-exchange-dlp-rules.ps1 -Mode Audit -IncidentMailbox soc@empresa.example -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateSet('Status', 'Audit', 'Block', 'Remove')][string] $Mode = 'Status',
  [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')][string] $IncidentMailbox
)
$ErrorActionPreference = 'Stop'

if (-not (Get-Command Get-TransportRule -ErrorAction SilentlyContinue)) {
  throw 'No hay sesión de Exchange Online. Ejecuta antes Connect-ExchangeOnline.'
}
if ($Mode -in @('Audit', 'Block') -and -not $IncidentMailbox) {
  throw 'Indica -IncidentMailbox con el buzón del SOC que recibirá los informes.'
}

# Exchange no documenta cuantificadores como {20}: se repite el carácter. Sin distinguir mayúsculas.
$w = '\w'; $s = '\S'
$credentials = @(
  '-----BEGIN \w*\s*PRIVATE KEY'
  '(ghp|gho|ghu|ghs|ghr)_' + $w * 20
  'github_pat_' + $w * 20
  'xox(a|b|p|r|s)-\d\d\d\d\d\d\d\d\w*-'
  'AIza' + $s * 30
  'AccountKey=' + $s * 30
  'sk-(proj|svcacct|admin|ant)-' + $s * 20
  'sk-' + $w * 32
  'aws_secret_access_key\W*\s*(=|:)\s*' + $s * 20
  '(postgres|postgresql|mysql|mongodb|mongodb\+srv)://\S*:\S*@'
  '(client_secret|api_key|apikey|access_token)\W*\s*(=|:)\s*' + $s * 16
)
$shortPasswords = @('(contraseña|contrasena|password|clave)\s*(=|:)\s*' + $s * 6)

$definitions = @(
  @{ Name = 'RabbitDLP - Credenciales en el texto'; Condition = 'SubjectOrBodyMatchesPatterns'; Patterns = $credentials; CanBlock = $true }
  @{ Name = 'RabbitDLP - Credenciales en adjuntos'; Condition = 'AttachmentMatchesPatterns'; Patterns = $credentials; CanBlock = $true }
  @{ Name = 'RabbitDLP - Posible contraseña en el texto'; Condition = 'SubjectOrBodyMatchesPatterns'; Patterns = $shortPasswords; CanBlock = $false }
  @{ Name = 'RabbitDLP - Posible contraseña en adjuntos'; Condition = 'AttachmentMatchesPatterns'; Patterns = $shortPasswords; CanBlock = $false }
)

$existing = @(Get-TransportRule -ResultSize Unlimited | Where-Object { $_.Name -in $definitions.Name })

if ($Mode -eq 'Status') {
  foreach ($definition in $definitions) {
    $rule = $existing | Where-Object { $_.Name -eq $definition.Name } | Select-Object -First 1
    [pscustomobject]@{ Regla = $definition.Name; Estado = $(if ($rule) { $rule.State } else { 'No existe' }); Modo = $(if ($rule) { $rule.Mode }) }
  }
  return
}

if ($Mode -eq 'Remove') {
  foreach ($rule in $existing) {
    if ($PSCmdlet.ShouldProcess($rule.Name, 'Eliminar regla de correo')) { Remove-TransportRule -Identity $rule.Name -Confirm:$false }
  }
  return
}

foreach ($definition in $definitions) {
  $blocks = $definition.CanBlock -and $Mode -eq 'Block'
  $rule = @{
    SentToScope = 'NotInOrganization'
    # En modo Audit el correo sale y el informe se envía igual.
    Mode = $(if ($blocks) { 'Enforce' } else { 'Audit' })
    SetAuditSeverity = $(if ($definition.CanBlock) { 'High' } else { 'Medium' })
    GenerateIncidentReport = $IncidentMailbox
    # Ni el correo original ni el texto encontrado: el informe no debe copiar la credencial.
    IncidentReportContent = @('Sender', 'Recipients', 'Severity', 'RuleDetections')
    Comments = 'Creada por set-exchange-dlp-rules.ps1 (B89). No la edites a mano: se sobrescribe.'
  }
  $rule[$definition.Condition] = $definition.Patterns
  if ($definition.CanBlock) {
    $rule.RejectMessageReasonText = 'El correo no se envió porque parece contener una clave o contraseña. Quítala y compártela por la bóveda de la empresa.'
  }
  $exists = @($existing | Where-Object { $_.Name -eq $definition.Name }).Count -gt 0
  $action = if ($blocks) { 'Bloquear y avisar' } else { 'Solo avisar' }
  if (-not $PSCmdlet.ShouldProcess($definition.Name, $action)) { continue }
  if ($exists) { Set-TransportRule -Identity $definition.Name @rule } else { $null = New-TransportRule -Name $definition.Name @rule }
  Write-Output "$($definition.Name): $action"
}
