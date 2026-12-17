# F22 run wrapper: ejecuta TREZ bajo e3dbg y captura Sysmon/artefactos en la misma ventana.
$ErrorActionPreference = 'SilentlyContinue'
$log = @()
function L($m) { $script:log += ((Get-Date).ToUniversalTime().ToString('o') + ' ' + $m) }

$run = if ($args.Count -gt 0) { $args[0] } else { 'runX' }
$target = if ($args.Count -gt 1) { $args[1] } else { 'C:\tools\TREZ_cor_systemsp_safe.exe' }
$jsonl = "C:\infra\e3dbg-$run.jsonl"
$sysmonOut = "C:\infra\f22-$run-sysmon.xml"
$summaryOut = "C:\infra\f22-$run-summary.txt"

# Diversión local de dominios a infraestructura controlada.
$hosts = 'C:\Windows\System32\drivers\etc\hosts'
$entries = @(
 '127.0.0.1 reddit.com','127.0.0.1 www.reddit.com',
 '127.0.0.1 pastebin.com','127.0.0.1 www.pastebin.com',
 '127.0.0.1 dropbox.com','127.0.0.1 www.dropbox.com',
 '127.0.0.1 api.telegram.org','127.0.0.1 github.com','127.0.0.1 raw.githubusercontent.com'
)
$cur = Get-Content $hosts
$added = 0
foreach ($e in $entries) { if ($cur -notcontains $e) { Add-Content -Path $hosts -Value $e; $added++ } }
L("hosts-added=$added")
ipconfig /flushdns | Out-Null
L('flushdns-done')

# Limpieza de procesos y precondiciones.
Get-Process e3dbg,TREZ_cor_systemsp_safe,TREZ_cor_systemsp_safe_e3http,TREZ_cor_systemsp_safe_e3http_dropboxhttp -ErrorAction SilentlyContinue | Stop-Process -Force
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'dlldll|SystemSP\\SystemSP|max\.vbs' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Get-Process gminst-infra-server -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1
Remove-Item "$env:TEMP\seksys7netsy" -Force
Remove-Item C:\ProgramData\TXT1,C:\ProgramData\TXT2,C:\ProgramData\archive.rar -Force
Remove-Item C:\ProgramData\SystemSP -Recurse -Force
Remove-Item $jsonl,$sysmonOut,$summaryOut -Force
L('preclean-done')

# Infra controlada.
Start-Process -FilePath 'C:\infra\gminst-infra-server.exe' -WorkingDirectory 'C:\infra' -WindowStyle Hidden -RedirectStandardOutput 'C:\infra\infra-stdout.log' -RedirectStandardError 'C:\infra\infra-stderr.log'
Start-Sleep 3
$infraUp = (Get-Process gminst-infra-server -ErrorAction SilentlyContinue) -ne $null
L("infra-started=$infraUp")

# Lanzamiento instrumentado.
$t0 = [DateTime]::UtcNow
Set-Content "C:\infra\e3dbg-$run-t0.txt" $t0.ToString('o')
Start-Process -FilePath 'C:\tools\e3dbg.exe' -ArgumentList @($target, $jsonl, '60000') -WorkingDirectory 'C:\tools' -WindowStyle Hidden
L("trez-debug-launched t0=$($t0.ToString('o'))")
Start-Sleep 34

# Exportación Sysmon acotada a la ventana.
$events = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1,3,5,11,22;StartTime=$t0.AddSeconds(-5)}
($events | ForEach-Object { $_.ToXml() }) -join "`n" | Set-Content -Path $sysmonOut -Encoding UTF8
L("sysmon-exported events=$($events.Count)")

# Estado final y artefactos.
$state = @()
$state += "t0=$($t0.ToString('o'))"
$state += "e3dbg_running="+((Get-Process e3dbg -ErrorAction SilentlyContinue) -ne $null)
$state += "target="+$target
$state += "trez_running="+((Get-CimInstance Win32_Process -Filter "Name like 'TREZ_cor_systemsp_safe%'" -ErrorAction SilentlyContinue) -ne $null)
$state += "marker="+(Test-Path "$env:TEMP\seksys7netsy")
$state += "txt1="+(Test-Path C:\ProgramData\TXT1)
$state += "txt2="+(Test-Path C:\ProgramData\TXT2)
$state += "archive="+(Test-Path C:\ProgramData\archive.rar)
$state += "systemsp="+(Test-Path C:\ProgramData\SystemSP)
$state += "jsonl_len="+(Get-Item $jsonl -ErrorAction SilentlyContinue).Length
$state += "sysmon_events=$($events.Count)"
$state | Set-Content $summaryOut -Encoding UTF8
L('state-written')
Set-Content "C:\infra\f22-$run-wrapper.log" ($log -join "`n") -Encoding UTF8
Write-Output "F22-$run-DONE"
