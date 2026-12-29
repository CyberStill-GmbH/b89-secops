<#
  Prueba de extremo a extremo, sin privilegios, del cifrado al salir. Ejecuta el agente real sobre un
  paquete extraído (build-windows-package.ps1 -ProtectBinaryPath) con credenciales sintéticas.
  powershell -NoProfile -ExecutionPolicy Bypass -File test-ferrispector-protection.ps1 -PackageDirectory <carpeta>
#>
param([Parameter(Mandatory = $true)][string] $PackageDirectory)
$ErrorActionPreference = 'Stop'
$package = (Resolve-Path -LiteralPath $PackageDirectory).ProviderPath
$agent = Join-Path $package 'ferrispector.ps1'
$tool = Join-Path $package 'bin\rabbitdlp-protect.exe'
# Fuera de %TEMP%: está dentro de AppData, que el modo «all» excluye a propósito.
$root = Join-Path $env:PUBLIC ('rabbitdlp-test-' + [guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'; $local = Join-Path $root 'local'; $cloud = Join-Path $root 'nube'; $usb = Join-Path $root 'usb'
$null = New-Item -ItemType Directory -Path $data, $local, $cloud, $usb
$secret = 'token = ghp_' + ('Aa1' * 12)
$key = Join-Path $root 'clave.txt'
$recipient = (& $tool keygen --out $key | ConvertFrom-Json).recipient
$process = $null; $drive = $null; $console = $null

function Assert-That { param([bool] $Condition, [string] $Message) if (-not $Condition) { throw "FALLO: $Message" }; Write-Output "ok  $Message" }
function Wait-Until { param([scriptblock] $Test, [int] $Seconds = 40)
  $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
  while ([DateTime]::UtcNow -lt $deadline) { if (& $Test) { return $true }; Start-Sleep -Milliseconds 250 }
  return $false
}
function Get-Events { param([string] $Type)
  if (-not (Test-Path -LiteralPath "$data\events.jsonl")) { return @() }
  @(Get-Content -LiteralPath "$data\events.jsonl" | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.event_type -eq $Type })
}
function Start-Agent { param([string] $Mode, [string] $PublicKey = $recipient, [string] $ConsoleUrl)
  @{ schema_version = 2; rules_path = "$package\policy\dlp-rules.yarc"; fingerprints_path = "$package\policy\fingerprints.sha256"
    events_path = "$data\events.jsonl"; watch_roots = @($local); include_subdirectories = $true
    protect_mode = $Mode; protect_recipient = $PublicKey; egress_roots = @($cloud | Where-Object { $Mode -ne 'off' })
    control_plane_url = $ConsoleUrl; agent_credential = $(if ($ConsoleUrl) { 'credencial-sintetica' }) } |
    ConvertTo-Json | Set-Content -LiteralPath "$data\config.json" -Encoding utf8
  Remove-Item -LiteralPath "$data\events.jsonl" -ErrorAction SilentlyContinue
  $script:process = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$agent`"", '-Mode', 'Watch', '-ConfigPath', "`"$data\config.json`"")
  if (-not (Wait-Until { @(Get-Events 'scan_summary').Count -gt 0 } 60)) { throw 'El agente no arrancó.' }
}
function Stop-Agent { if ($script:process) { Stop-Process -Id $script:process.Id -Force -ErrorAction SilentlyContinue; $script:process.WaitForExit(); $script:process = $null } }

try {
  # Ya estaban en las carpetas antes de activar el cifrado.
  [IO.File]::WriteAllText("$cloud\antiguo.txt", $secret); [IO.File]::WriteAllText("$local\trabajo.txt", $secret)
  Start-Agent -Mode 'egress'
  Assert-That (Test-Path "$cloud\antiguo.txt") 'activar no cifra lo que ya existía'

  1..12 | ForEach-Object { [IO.File]::WriteAllText("$cloud\claves $_.txt", "$secret$_") }
  [IO.File]::WriteAllText("$cloud\normal.txt", 'sin datos sensibles')
  Copy-Item "$local\trabajo.txt" "$cloud\copia año.txt"
  Move-Item "$cloud\antiguo.txt" "$cloud\movido.txt"
  Assert-That (Wait-Until { @(Get-ChildItem $cloud -Filter '*.rabbit').Count -eq 14 }) 'se cifran los 14 archivos de una copia múltiple'
  Assert-That (@(Get-ChildItem $cloud -Filter '*.txt').Count -eq 1 -and (Test-Path "$cloud\normal.txt")) 'solo queda legible el archivo sin datos sensibles'
  Assert-That (Test-Path "$local\trabajo.txt") 'el original de trabajo en el equipo no se toca'
  Assert-That (-not (Select-String -Path "$cloud\*.rabbit" -SimpleMatch 'ghp_' -Quiet)) 'lo que sale es ilegible'
  $null = & $tool open --identity $key --in "$cloud\copia año.txt.rabbit" --out "$root\abierto.txt"
  Assert-That ([IO.File]::ReadAllText("$root\abierto.txt") -eq $secret) 'la empresa lo recupera con su clave'
  $events = @(Get-Events 'file_protection')
  Assert-That ($events.Count -eq 14 -and @($events | Where-Object { $_.protect_status -ne 'encrypted' -or $_.protect_channel -ne 'shared-folder' }).Count -eq 0) 'hay un evento de alerta por archivo'
  Assert-That (-not (Select-String -LiteralPath "$data\events.jsonl" -SimpleMatch $secret -Quiet)) 'los eventos no llevan el secreto en claro (la ruta sí: docs/33)'

  # Word: el dato está dentro de un archivo comprimido.
  Add-Type -AssemblyName System.IO.Compression
  $stream = [IO.File]::Create("$root\informe.docx"); $zip = [IO.Compression.ZipArchive]::new($stream, 'Create')
  foreach ($part in @(@('[Content_Types].xml', '<Types/>'), @('word/document.xml', "<w:document><w:p><w:r><w:t>token = ghp_Aa1</w:t></w:r><w:r><w:t>$('Aa1' * 11)</w:t></w:r></w:p></w:document>"))) {
    $writer = [IO.StreamWriter]::new($zip.CreateEntry($part[0]).Open()); $writer.Write($part[1]); $writer.Dispose()
  }
  $zip.Dispose(); $stream.Dispose()
  Copy-Item "$root\informe.docx" "$cloud\informe.docx"
  Assert-That (Wait-Until { Test-Path "$cloud\informe.docx.rabbit" }) 'se detecta y cifra un documento de Word'
  Assert-That (@(Get-ChildItem "$data\extract" -ErrorAction SilentlyContinue).Count -eq 0) 'no queda texto temporal en disco'

  # Un ZIP dentro de otro ZIP se revisa; lo que no se puede abrir solo se avisa.
  $stream = [IO.File]::Create("$root\anidado.zip"); $zip = [IO.Compression.ZipArchive]::new($stream, 'Create')
  $writer = $zip.CreateEntry('dentro/informe.docx').Open(); $inner = [IO.File]::ReadAllBytes("$root\informe.docx"); $writer.Write($inner, 0, $inner.Length); $writer.Dispose()
  $zip.Dispose(); $stream.Dispose()
  Copy-Item "$root\anidado.zip" "$cloud\anidado.zip"
  Assert-That (Wait-Until { Test-Path "$cloud\anidado.zip.rabbit" }) 'se detecta y cifra un documento dentro de dos ZIP'
  [IO.File]::WriteAllBytes("$cloud\respaldo.7z", [byte[]](0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C) + [byte[]]::new(64))
  # ZIP con contraseña: basta marcar como cifrada la única entrada (bit 0 en las dos cabeceras).
  $locked = [IO.File]::ReadAllBytes("$root\anidado.zip"); $locked[6] = $locked[6] -bor 1
  for ($i = $locked.Length - 46; $i -ge 0; $i--) { if ($locked[$i] -eq 0x50 -and $locked[$i + 1] -eq 0x4B -and $locked[$i + 2] -eq 1 -and $locked[$i + 3] -eq 2) { $locked[$i + 8] = $locked[$i + 8] -bor 1; break } }
  [IO.File]::WriteAllBytes("$cloud\con clave.zip", $locked)
  Assert-That (Wait-Until { @(Get-Events 'egress_unreadable').Count -eq 2 }) 'un 7z y un ZIP con contraseña generan aviso'
  Assert-That ((@(Get-Events 'egress_unreadable' | ForEach-Object { $_.action_code } | Sort-Object) -join ',') -eq 'ARCHIVE_PARTLY_UNREADABLE,ARCHIVE_UNSUPPORTED') 'cada uno con su motivo'
  Assert-That ((Test-Path "$cloud\respaldo.7z") -and (Test-Path "$cloud\con clave.zip")) 'y no se tocan'

  # PDF mínimo. El token va partido: en el archivo no aparece entero y hay que extraer el texto.
  $body = "BT /F1 12 Tf 72 720 Td [($($secret.Substring(0, 20))) ($($secret.Substring(20)))] TJ ET"
  $objects = @('<</Type/Catalog/Pages 2 0 R>>', '<</Type/Pages/Kids[3 0 R]/Count 1>>',
    '<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>',
    "<</Length $($body.Length)>>`nstream`n$body`nendstream", '<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>')
  $pdf = "%PDF-1.4`n"; $xref = "0000000000 65535 f `n"
  for ($i = 0; $i -lt $objects.Count; $i++) { $xref += ('{0:D10} 00000 n ' -f $pdf.Length) + "`n"; $pdf += "$($i + 1) 0 obj`n$($objects[$i])`nendobj`n" }
  $pdf += "xref`n0 6`n$($xref)trailer`n<</Size 6/Root 1 0 R>>`nstartxref`n$($pdf.Length)`n%%EOF"
  [IO.File]::WriteAllText("$cloud\informe.pdf", $pdf, [Text.Encoding]::ASCII)
  Assert-That (Wait-Until { Test-Path "$cloud\informe.pdf.rabbit" }) 'se detecta y cifra un PDF'

  # Un archivo abierto por otro programa se cifra en cuanto se libera.
  $held = [IO.File]::Open("$cloud\abierto.txt", 'Create', 'Write', 'Read')
  $bytes = [Text.Encoding]::ASCII.GetBytes($secret); $held.Write($bytes, 0, $bytes.Length); $held.Flush()
  Start-Sleep -Seconds 6
  Assert-That (-not (Test-Path "$cloud\abierto.txt.rabbit")) 'un archivo en uso espera'
  $held.Dispose()
  Assert-That (Wait-Until { Test-Path "$cloud\abierto.txt.rabbit" }) 'y se cifra al cerrarse'
  Stop-Agent

  # Modo «all»: lo adjuntado a un correo desde el equipo ya está cifrado.
  Start-Agent -Mode 'all'
  [IO.File]::WriteAllText("$local\nuevo.txt", $secret)
  Assert-That (Wait-Until { Test-Path "$local\nuevo.txt.rabbit" }) 'modo all: cifra en la carpeta vigilada'
  Assert-That (Test-Path "$local\trabajo.txt") 'modo all: no cifra de golpe lo que ya existía'
  Stop-Agent

  Start-Agent -Mode 'egress' -PublicKey 'age1mala'
  [IO.File]::WriteAllText("$cloud\legible.txt", $secret)
  Assert-That (Wait-Until { @(Get-Events 'match').Count -gt 0 }) 'con una clave inválida sigue detectando'
  Assert-That (@(Get-Events 'protection_unavailable')[0].error_code -eq 'RECIPIENT_INVALID' -and (Test-Path "$cloud\legible.txt")) 'y avisa de que no puede cifrar'
  Stop-Agent

  # Activación desde la consola: una API mínima entrega la política y guarda el acuse del agente.
  $port = 18000 + (Get-Random -Maximum 2000); $url = "http://localhost:$port"
  function Set-ConsolePolicy { param([int] $Revision, [string] $Mode, [string] $PublicKey, [string[]] $Roots = @())
    @{ revision = $Revision; policyVersion = "1.$Revision.0"; enabledRuleIds = @('B89_CRED_GITHUB_TOKEN'); fingerprintsSha256 = @()
      quarantineExactFingerprints = $false; detectOnlyRuleIds = @('B89_SECRET_SHORT_PASSWORD'); extendedEnabledRuleIds = @()
      usbControl = @{ enabled = $false; engine = 'windows-local'; access = 'read-only'; supportedPlanConfirmed = $false; allowedGroups = @() }
      egressProtection = @{ mode = $Mode; recipient = $PublicKey; egressRoots = @($Roots) } } |
      ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$root\politica.json.tmp" -Encoding utf8
    Move-Item -LiteralPath "$root\politica.json.tmp" -Destination "$root\politica.json" -Force
  }
  function Wait-Ack { param([int] $Revision, [string] $Status, [string] $Code)
    Wait-Until { try { $a = Get-Content -LiteralPath "$root\acuse.json" -Raw -ErrorAction Stop | ConvertFrom-Json
        $a.revision -eq $Revision -and $a.egressProtection.status -eq $Status -and [string]$a.egressProtection.code -eq $Code } catch { $false } } 60
  }
  $startConsole = {
    Start-Job -ArgumentList $url, $root -ScriptBlock {
      param($url, $root)
      $listener = [Net.HttpListener]::new(); $listener.Prefixes.Add("$url/"); $listener.Start()
      while ($true) {
        $context = $listener.GetContext(); $reply = '{}'
        if ($context.Request.Url.AbsolutePath -like '*/policy') { $reply = [IO.File]::ReadAllText("$root\politica.json") }
        elseif ($context.Request.Url.AbsolutePath -like '*/ack') {
          $reader = [IO.StreamReader]::new($context.Request.InputStream, [Text.Encoding]::UTF8)
          [IO.File]::WriteAllText("$root\acuse.json", $reader.ReadToEnd())
        }
        $bytes = [Text.Encoding]::UTF8.GetBytes($reply); $context.Response.ContentType = 'application/json'
        $context.Response.OutputStream.Write($bytes, 0, $bytes.Length); $context.Response.Close()
      }
    }
  }
  $nube2 = Join-Path $root 'ana\NubePersonal'; $null = New-Item -ItemType Directory -Path $nube2
  Set-ConsolePolicy -Revision 1 -Mode 'off' -PublicKey ''
  $console = & $startConsole
  Start-Agent -Mode 'off' -PublicKey '' -ConsoleUrl $url
  Assert-That (Wait-Ack 1 'disabled' '') 'consola: sin activar, el equipo informa apagado'
  [IO.File]::WriteAllText("$nube2\antes.txt", $secret)
  Set-ConsolePolicy -Revision 2 -Mode 'egress' -PublicKey $recipient -Roots "$root\*\NubePers*", 'C:\Windows', 'C:\Users'
  Assert-That (Wait-Ack 2 'active' '') 'consola: el cifrado se activa sin reinstalar'
  [IO.File]::WriteAllText("$nube2\nuevo.txt", $secret)
  Assert-That (Wait-Until { Test-Path "$nube2\nuevo.txt.rabbit" }) 'consola: cifra en la carpeta indicada con comodines'
  Assert-That (Test-Path "$nube2\antes.txt") 'consola: no cifra lo que ya existía'
  [IO.File]::WriteAllText("$nube2\corta.txt", "usuario: prueba`r`ncontraseña: Sintetica123`r`n")
  Assert-That (Wait-Until { @(Get-Events 'match' | Where-Object { $_.yara_rule_id -eq 'B89_SECRET_SHORT_PASSWORD' }).Count -gt 0 }) 'contraseña corta: alerta'
  Start-Sleep -Seconds 2
  Assert-That (Test-Path "$nube2\corta.txt") 'contraseña corta: no cifra el archivo'
  # Quien tome la consola no puede imponer su propia clave.
  $otherKey = (& $tool keygen --out "$root\otra.txt" | ConvertFrom-Json).recipient
  Set-ConsolePolicy -Revision 3 -Mode 'egress' -PublicKey $otherKey -Roots "$root\*\NubePers*"
  Assert-That (Wait-Ack 3 'error' 'RECIPIENT_PIN_MISMATCH') 'consola: se rechaza el cambio de clave y se informa'
  [IO.File]::WriteAllText("$nube2\fijada.txt", $secret)
  Assert-That (Wait-Until { Test-Path "$nube2\fijada.txt.rabbit" }) 'consola: sigue cifrando'
  $null = & $tool open --identity $key --in "$nube2\fijada.txt.rabbit" --out "$root\fijada.txt"
  Assert-That ([IO.File]::ReadAllText("$root\fijada.txt") -eq $secret) 'consola: con la clave original'
  # Reinicio sin red: vale la última política recibida.
  Stop-Agent; Remove-Job $console -Force; $console = $null
  Start-Agent -Mode 'off' -PublicKey '' -ConsoleUrl $url
  [IO.File]::WriteAllText("$nube2\sinred.txt", $secret)
  Assert-That (Wait-Until { Test-Path "$nube2\sinred.txt.rabbit" } 60) 'sin red tras reiniciar: sigue cifrando'
  Stop-Agent
  Set-ConsolePolicy -Revision 4 -Mode 'off' -PublicKey ''
  Remove-Item -LiteralPath "$root\acuse.json" -Force
  $console = & $startConsole
  Start-Agent -Mode 'off' -PublicKey '' -ConsoleUrl $url
  Assert-That (Wait-Ack 4 'disabled' '') 'consola: se puede apagar'
  [IO.File]::WriteAllText("$nube2\apagado.txt", $secret); Start-Sleep -Seconds 4
  Assert-That (Test-Path "$nube2\apagado.txt") 'consola: apagado, deja de cifrar'
  Stop-Agent

  # USB: sin hardware ni privilegios, una unidad subst hace de memoria; solo se simula la detección
  # del dispositivo. El vigilante, la cola y el cifrado son los reales.
  $ast = [Management.Automation.Language.Parser]::ParseFile($agent, [ref]$null, [ref]$null)
  foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
  foreach ($st in $ast.EndBlock.Statements) { if ($st.Extent.Text -match '^\$script:(FerrispectorLimits|StorageFlags|SkipReasons|ProtectRetry\w+|SecretKey|EgressControl|FingerprintNames|RemovableDrives|CloudFolderPattern|ConsoleUser|Guard\w+|LastGuardPublishAt|ProtectedPaths\w*|RuleLabels) =') { . ([scriptblock]::Create($st.Extent.Text)) } }
  . (Join-Path $package 'rabbitdlp-quarantine.ps1'); . (Join-Path $package 'rabbitdlp-protect.ps1')
  function Test-RabbitDlpRemovableDrive { param([string] $Letter) return $true }
  $letter = @([char[]](90..71) | Where-Object { -not (Test-Path "$($_):\") })[0]
  & subst.exe "$($letter):" $usb; $drive = "$($letter):"
  [IO.File]::WriteAllText("$usb\personal.txt", $secret)
  $script:GuardRoot = Join-Path $data 'guard'
  $script:DataRoot = $data; $script:EventPath = "$data\events.jsonl"; $script:YaraPath = "$package\bin\yr.exe"; $script:RulesPath = "$package\policy\dlp-rules.yarc"
  $script:EnabledRuleIds = @{ B89_CRED_GITHUB_TOKEN = $true }; $script:FingerprintSet = @{}; $script:LastScanned = @{}; $script:EventScanned = @{}; $script:ProtectRetries = @{}
  $script:Pending = [Collections.Concurrent.BlockingCollection[string]]::new()
  Initialize-RabbitDlpProtection -Config ([pscustomobject]@{ protect_mode = 'egress'; protect_recipient = $recipient }) -ToolPath $tool
  Connect-FerrispectorRemovable -DriveName $drive
  Copy-Item "$local\trabajo.txt" "$drive\usb.txt"
  $null = Wait-Until { $script:Pending.Count -gt 0 } 10; Start-Sleep -Milliseconds 500
  $next = ''; while ($script:Pending.TryTake([ref]$next, 200)) { Invoke-FerrispectorFileEvent -Path $next }
  Assert-That ((Test-Path "$drive\usb.txt.rabbit") -and -not (Test-Path "$drive\usb.txt")) 'USB: la copia queda cifrada'
  Assert-That (Test-Path "$drive\personal.txt") 'USB: no se toca lo que el USB ya traía'
  Assert-That (@(Get-Events 'file_protection' | Where-Object { $_.protect_channel -eq 'removable' }).Count -eq 1) 'USB: genera su evento'
  Disconnect-FerrispectorRemovable -Root "$drive\"
  Write-Output 'PASS: cifrado al salir del equipo'
}
finally {
  Stop-Agent
  if ($console) { Remove-Job $console -Force }
  if ($drive) { & subst.exe $drive /d }
  Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
