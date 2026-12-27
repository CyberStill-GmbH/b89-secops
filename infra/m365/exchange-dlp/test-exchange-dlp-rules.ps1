# Prueba sin conexión: simula los cmdlets de Exchange y comprueba los patrones con datos sintéticos.
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'set-exchange-dlp-rules.ps1'
$global:Rules = @{}; $global:Writes = 0
function global:Get-TransportRule { param($ResultSize) @($global:Rules.Values | ForEach-Object { [pscustomobject]$_ }) }
function global:New-TransportRule { param($Name, $SentToScope, $Mode, $SetAuditSeverity, $GenerateIncidentReport, $IncidentReportContent, $Comments, $RejectMessageReasonText, $SubjectOrBodyMatchesPatterns, $AttachmentMatchesPatterns)
  if ($global:Rules.ContainsKey($Name)) { throw "duplicada: $Name" }
  $global:Writes++; $global:Rules[$Name] = @{ State = 'Enabled' } + $PSBoundParameters }
function global:Set-TransportRule { param($Identity, $SentToScope, $Mode, $SetAuditSeverity, $GenerateIncidentReport, $IncidentReportContent, $Comments, $RejectMessageReasonText, $SubjectOrBodyMatchesPatterns, $AttachmentMatchesPatterns)
  $global:Writes++; $null = $PSBoundParameters.Remove('Identity'); $global:Rules[$Identity] = @{ State = 'Enabled'; Name = $Identity } + $PSBoundParameters }
function global:Remove-TransportRule { param($Identity, [switch] $Confirm) $global:Writes++; $global:Rules.Remove($Identity) }
function Assert-That { param([bool] $Condition, [string] $Message) if (-not $Condition) { throw "FALLO: $Message" }; "ok  $Message" }

try {
  $null = & $script
  Assert-That ($Writes -eq 0) 'sin parámetros solo consulta'
  & $script -Mode Audit -IncidentMailbox soc@empresa.example -WhatIf
  Assert-That ($Writes -eq 0) '-WhatIf no cambia nada'
  $failed = $false; try { & $script -Mode Block -Confirm:$false } catch { $failed = $true }
  Assert-That ($failed -and $Writes -eq 0) 'exige el buzón del SOC'

  $global:Rules['Regla de otra persona'] = @{ Name = 'Regla de otra persona'; State = 'Enabled'; Mode = 'Enforce' }
  $null = & $script -Mode Audit -IncidentMailbox soc@empresa.example -Confirm:$false
  $ours = @($Rules.Values | Where-Object { $_.Name -like 'RabbitDLP*' })
  Assert-That ($ours.Count -eq 4 -and @($ours | Where-Object { $_.Mode -ne 'Audit' -or $_.SentToScope -ne 'NotInOrganization' }).Count -eq 0) 'Audit: cuatro reglas, solo correo externo, sin bloquear'
  Assert-That (@($ours | Where-Object { $_.IncidentReportContent -contains 'IdMatch' -or $_.IncidentReportContent -contains 'AttachOriginalMail' }).Count -eq 0) 'el informe no copia la credencial'
  $null = & $script -Mode Block -IncidentMailbox soc@empresa.example -Confirm:$false
  $enforced = @($Rules.Values | Where-Object { $_.Name -like 'RabbitDLP*' -and $_.Mode -eq 'Enforce' })
  Assert-That ($enforced.Count -eq 2 -and @($enforced | Where-Object { $_.Name -notlike '*Credenciales*' }).Count -eq 0) 'Block: solo las credenciales, sin duplicar reglas'

  $credentials = $Rules['RabbitDLP - Credenciales en el texto'].SubjectOrBodyMatchesPatterns
  $short = $Rules['RabbitDLP - Posible contraseña en el texto'].SubjectOrBodyMatchesPatterns
  function Test-Match { param($Patterns, [string] $Text) @($Patterns | Where-Object { $Text -match $_ }).Count -gt 0 }
  Assert-That (@($credentials + $short | Where-Object { $_.Length -gt 128 -or $_ -match '\{|\(\?' }).Count -eq 0) 'patrones cortos y sin sintaxis avanzada'
  $b = 'Aa1' * 14
  foreach ($text in @(
      ('-----BEGIN ' + 'PRIVATE KEY-----'), ('-----BEGIN RSA ' + 'PRIVATE KEY-----'), "ghp_$b", "github_pat_$b", "xoxb-1234567890-$b", "AIza$b", "AccountKey=$b", "sk-proj-$b", "sk-$b",
      "aws_secret_access_key = $b", 'postgres://usuario:sintetica@bd.example/x', "`"client_secret`": `"$b`"")) {
    if (-not (Test-Match $credentials $text)) { throw "FALLO: no detecta el caso $($text.Substring(0, 8))..." }
  }
  'ok  detecta los 12 tipos de credencial'
  foreach ($text in @('Adjunto el informe sk-8 de la obra', 'Revisa https://empresa.example/ayuda', 'api_key: pendiente', 'La clave del proyecto es comunicar bien', 'ghp_ejemplo', 'mysql://servidor/bd')) {
    if (Test-Match $credentials $text) { throw "FALLO: bloquearía un correo normal: $text" }
  }
  'ok  no bloquea correos normales'
  Assert-That ((Test-Match $short 'Contraseña: Sintetica1') -and -not (Test-Match $short 'La clave del proyecto es comunicar bien')) 'contraseña corta: avisa sin confundirse con una frase'

  $null = & $script -Mode Remove -Confirm:$false
  Assert-That ($Rules.Count -eq 1 -and $Rules.ContainsKey('Regla de otra persona')) 'Remove: solo borra las suyas'
  'PASS: reglas de correo'
}
finally { Remove-Item Function:\Get-TransportRule, Function:\New-TransportRule, Function:\Set-TransportRule, Function:\Remove-TransportRule }
