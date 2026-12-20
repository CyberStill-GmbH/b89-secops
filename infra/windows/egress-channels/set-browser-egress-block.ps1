#Requires -Version 5.1
<#
.SYNOPSIS
  Bloquea en los navegadores los sitios por donde suele salir un archivo (WhatsApp Web, Telegram, nubes personales).
.DESCRIPTION
  Usa las directivas locales de Edge, Chrome, Brave y Firefox. No necesita licencia de Microsoft ni dominio.
  Agrega sus entradas a las que ya existan y recuerda cuáles puso: Remove quita solo esas.
  El valor por defecto, Status, no cambia nada. Con -WhatIf se ve lo que haría Apply o Remove.
.EXAMPLE
  .\set-browser-egress-block.ps1 -Mode Apply -WhatIf
.EXAMPLE
  .\set-browser-egress-block.ps1 -Mode Apply -Sites web.whatsapp.com,wetransfer.com
#>
[CmdletBinding(SupportsShouldProcess)]
param(
  [ValidateSet('Status', 'Apply', 'Remove')][string]$Mode = 'Status',
  [ValidatePattern('^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')]
  [string[]]$Sites = @('web.whatsapp.com', 'web.telegram.org', 'wetransfer.com', 'dropbox.com', 'mega.nz', 'drive.google.com'),
  # Solo para pruebas: otra raíz del registro.
  [string]$Root = 'HKLM:\SOFTWARE'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$browsers = @(
  @{ name = 'Edge'; path = 'Policies\Microsoft\Edge\URLBlocklist'; format = '{0}' }
  @{ name = 'Chrome'; path = 'Policies\Google\Chrome\URLBlocklist'; format = '{0}' }
  @{ name = 'Brave'; path = 'Policies\BraveSoftware\Brave\URLBlocklist'; format = '{0}' }
  @{ name = 'Firefox'; path = 'Policies\Mozilla\Firefox\WebsiteFilter\Block'; format = '*://*.{0}/*' }
)
$ledger = Join-Path $Root 'B89\BrowserEgressBlock'

function Get-Entries([string]$Path) {
  $entries = [ordered]@{}
  if (Test-Path -LiteralPath $Path) {
    $key = Get-Item -LiteralPath $Path
    foreach ($name in $key.GetValueNames()) { $entries[$name] = [string]$key.GetValue($name) }
  }
  return $entries
}

function Set-Entry([string]$Path, [string]$Name, [string]$Value) {
  if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
  New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType String -Force | Out-Null
}

if ($Mode -ne 'Status' -and $Root -like 'HKLM:*' -and -not $WhatIfPreference) {
  $identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Abre PowerShell como administrador.' }
}

foreach ($browser in $browsers) {
  $path = Join-Path $Root $browser.path
  $mine = Join-Path $ledger $browser.name
  $current = Get-Entries $path
  $recorded = Get-Entries $mine

  if ($Mode -eq 'Apply') {
    foreach ($site in $Sites) {
      $value = $browser.format -f $site
      if (@($current.Values) -contains $value) { continue }
      $number = 1
      while ($current.Contains([string]$number)) { $number++ }
      if ($PSCmdlet.ShouldProcess($browser.name, "Bloquear $site")) {
        # Primero el registro propio: si algo se corta, Remove todavía sabe qué quitar.
        Set-Entry $mine ([string]$number) $value
        Set-Entry $path ([string]$number) $value
      }
      $current[[string]$number] = $value
    }
  }
  elseif ($Mode -eq 'Remove') {
    foreach ($name in @($recorded.Keys)) {
      # Si otra directiva cambió la entrada, ya no es nuestra.
      $same = $current.Contains($name) -and $current[$name] -eq $recorded[$name]
      if ($PSCmdlet.ShouldProcess($browser.name, "Quitar $($recorded[$name])")) {
        if ($same) { Remove-ItemProperty -LiteralPath $path -Name $name }
        Remove-ItemProperty -LiteralPath $mine -Name $name
      }
    }
  }

  $final = @((Get-Entries $path).Values)
  [pscustomobject]@{
    Navegador = $browser.name
    Bloqueados = @($Sites | Where-Object { $final -contains ($browser.format -f $_) }) -join ', '
    Faltan = @($Sites | Where-Object { $final -notcontains ($browser.format -f $_) }) -join ', '
    OtrasEntradas = @($final | Where-Object { $_ -notin @($Sites | ForEach-Object { $browser.format -f $_ }) }).Count
  }
}
if ($Mode -eq 'Remove' -and (Test-Path -LiteralPath $ledger) -and $PSCmdlet.ShouldProcess($ledger, 'Quitar el registro propio')) {
  Remove-Item -LiteralPath $ledger -Recurse -Force
}
