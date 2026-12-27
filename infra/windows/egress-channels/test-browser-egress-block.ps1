#Requires -Version 5.1
# Prueba el script en una rama temporal de HKCU; no toca las directivas reales del equipo.
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'set-browser-egress-block.ps1'
$root = 'HKCU:\Software\B89Test-' + [guid]::NewGuid().ToString('N')
$edge = Join-Path $root 'Policies\Microsoft\Edge\URLBlocklist'
function Assert([bool]$Condition, [string]$Name) { if (-not $Condition) { throw "FALLA: $Name" }; "ok  $Name" }
function Values([string]$Path) { $k = Get-Item -LiteralPath $Path; @($k.GetValueNames() | ForEach-Object { $k.GetValue($_) }) }
try {
  New-Item -Path $edge -Force | Out-Null
  New-ItemProperty -LiteralPath $edge -Name '1' -Value 'ya-estaba.example' | Out-Null
  $sites = 'web.whatsapp.com', 'wetransfer.com'

  & $script -Mode Apply -Root $root -Sites $sites -WhatIf | Out-Null
  Assert ((Values $edge).Count -eq 1) 'WhatIf no cambia nada'
  $status = & $script -Root $root -Sites $sites
  Assert (@($status | Where-Object Bloqueados).Count -eq 0) 'Status no cambia nada'

  $applied = & $script -Mode Apply -Root $root -Sites $sites
  Assert (@($applied | Where-Object Faltan).Count -eq 0) 'bloquea en los cuatro navegadores'
  Assert (((Values $edge) -join '|') -eq 'ya-estaba.example|web.whatsapp.com|wetransfer.com') 'conserva lo que ya había'
  Assert ((Values (Join-Path $root 'Policies\Mozilla\Firefox\WebsiteFilter\Block')) -contains '*://*.web.whatsapp.com/*') 'formato de Firefox'
  & $script -Mode Apply -Root $root -Sites $sites | Out-Null
  Assert ((Values $edge).Count -eq 3) 'repetir no duplica'

  Set-ItemProperty -LiteralPath $edge -Name '3' -Value 'de-otra-directiva.example'
  & $script -Mode Remove -Root $root -Sites $sites | Out-Null
  Assert (((Values $edge) -join '|') -eq 'ya-estaba.example|de-otra-directiva.example') 'quita solo lo suyo'
  Assert (-not (Test-Path (Join-Path $root 'B89\BrowserEgressBlock'))) 'no deja rastro'
  $rejected = $false
  try { & $script -Mode Apply -Root $root -Sites '*' | Out-Null } catch { $rejected = $true }
  Assert $rejected 'rechaza un sitio no válido'
  'TODO OK'
}
finally { if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force } }
