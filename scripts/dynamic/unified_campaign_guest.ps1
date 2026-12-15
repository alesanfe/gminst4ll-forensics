# Campaña unificada PCAP+Sysmon - script autocontenido para ejecución en guest.
# Diseño: una sola sesión guestcontrol, sin cmdlets que cuelgan el canal
# (prohibido Get-MpPreference, Get-NetAdapter, WMI, Resolve-DnsName).
$ErrorActionPreference = 'SilentlyContinue'
$log = @()
function L($m) { $script:log += ((Get-Date).ToUniversalTime().ToString('HH:mm:ss') + ' ' + $m) }

# 1. Entradas hosts para diversión DNS local
$hosts = 'C:\Windows\System32\drivers\etc\hosts'
$entries = @('127.0.0.1 reddit.com','127.0.0.1 www.reddit.com','127.0.0.1 pastebin.com','127.0.0.1 www.pastebin.com','127.0.0.1 dropbox.com','127.0.0.1 www.dropbox.com','127.0.0.1 api.telegram.org','127.0.0.1 github.com','127.0.0.1 raw.githubusercontent.com')
$cur = Get-Content $hosts
$added = 0
foreach ($e in $entries) { if ($cur -notcontains $e) { try { Add-Content -Path $hosts -Value $e -ErrorAction Stop; $added++ } catch { L('hosts-write-error') } } }
L("hosts-added=$added")

# 2. Flush DNS vía ipconfig (rápido, no cuelga)
ipconfig /flushdns | Out-Null
L('flushdns-done')

# 3. Limpiar estado: matar restos, borrar marcador, reiniciar infra
Get-Process TREZ_cor_systemsp_safe -ErrorAction SilentlyContinue | Stop-Process -Force
Get-Process gminst-infra-server -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item "$env:TEMP\seksys7netsy" -Force
Start-Sleep 1
Start-Process -FilePath 'C:\infra\gminst-infra-server.exe' -WorkingDirectory 'C:\infra' -WindowStyle Hidden -RedirectStandardOutput 'C:\infra\infra-stdout.log' -RedirectStandardError 'C:\infra\infra-stderr.log'
Start-Sleep 4
$infraUp = (Get-Process gminst-infra-server -ErrorAction SilentlyContinue) -ne $null
L("infra-started=$infraUp")

# 4. Lanzar TREZ con timestamp exacto
$t0 = [DateTime]::UtcNow.ToString('o')
Start-Process -FilePath 'C:\tools\TREZ_cor_systemsp_safe.exe' -WorkingDirectory 'C:\tools'
L("trez-launched t0=$t0")

# 5. Ventana de observación
Start-Sleep 80

# 6. Estado post-ejecución
$running = (Get-Process TREZ_cor_systemsp_safe -ErrorAction SilentlyContinue) -ne $null
$marker = Test-Path "$env:TEMP\seksys7netsy"
$rar = Test-Path 'C:\ProgramData\archive.rar'
$batch = Test-Path 'C:\ProgramData\run_batch.bat'
L("post-state running=$running marker=$marker archive=$rar batch=$batch")

# 7. Exportar Sysmon EID 1/3/22 de la ventana
$start = [DateTime]::UtcNow.AddMinutes(-6)
$events = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1,3,22;StartTime=$start}
$xml = ($events | ForEach-Object { $_.ToXml() }) -join "`n"
Set-Content -Path 'C:\infra\unified-sysmon.xml' -Value $xml -Encoding UTF8
L("sysmon-exported events=$($events.Count)")

# 8. Log de campaña
Set-Content -Path 'C:\infra\campaign-guest.log' -Value ($log -join "`n") -Encoding UTF8
Write-Output 'CAMPAIGN-DONE'
