# F23 — corrida sacrificial controlada de SystemSP original en VM aislada.
# Uso exclusivo en gminst4ll-analysis (intnet). Suprime temporalmente el reboot
# para capturar memoria/estado; no altera los comandos destructivos del payload original.
$ErrorActionPreference = 'SilentlyContinue'
$log = @()
function L($m) { $script:log += ((Get-Date).ToUniversalTime().ToString('o') + ' ' + $m) }

$run = if ($args.Count -gt 0) { $args[0] } else { 'f23run1' }
$target = if ($args.Count -gt 1) { $args[1] } else { 'Z:\TREZ_cor_systemsp_safe_e3http_dropboxhttp.exe' }
$work = "C:\infra\f23-$run"
New-Item -ItemType Directory -Force -Path $work | Out-Null

function Export-State($label) {
    $out = @()
    $out += "label=$label utc=" + ([DateTime]::UtcNow.ToString('o'))
    try { $out += 'UserInit=' + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name Userinit -ErrorAction Stop).Userinit } catch { $out += 'UserInit=ERR' }
    try { $out += 'EnableLUA=' + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction Stop).EnableLUA } catch { $out += 'EnableLUA=ERR'
    }
    $out += '--- bcdedit-current'
    $out += (bcdedit /enum '{current}' 2>&1 | Out-String)
    $out += '--- update-service-registry'
    foreach ($svc in 'wuauserv','UsoSvc','BITS','WaaSMedicSvc') {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
        $out += "$svc-key=" + (Test-Path $key)
        if (Test-Path $key) { $out += (reg query ("HKLM\SYSTEM\CurrentControlSet\Services\$svc") 2>&1 | Out-String) }
    }
    $out += '--- windows-update-policy'
    $out += (reg query 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' /s 2>&1 | Out-String)
    $out += '--- defender-preferences'
    try { $out += (Get-MpPreference 2>&1 | Out-String) } catch { $out += 'Get-MpPreference unavailable' }
    $out += '--- defender-exclusion-registry'
    $out += (reg query 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions' /s 2>&1 | Out-String)
    $out += '--- winre'
    $out += (reagentc /info 2>&1 | Out-String)
    $out += '--- tasks-filtered'
    $out += (schtasks /query /fo csv 2>$null | Select-String -Pattern 'Rodendron|Runtime Management|WindowsUpdate|UpdateOrchestrator' | Out-String)
    $out += '--- hosts'
    $hostsPath = 'C:\Windows\System32\drivers\etc\hosts'
    if (Test-Path $hostsPath) {
        $out += 'hosts-sha256=' + (Get-FileHash $hostsPath -Algorithm SHA256).Hash
        $out += (Get-Content $hostsPath -Raw | Out-String)
    }
    $out += '--- programdata-artifacts'
    foreach ($p in 'C:\ProgramData\TXT1','C:\ProgramData\TXT2','C:\ProgramData\archive.rar','C:\ProgramData\dlldll.bat','C:\ProgramData\dlldll.vbs','C:\ProgramData\SystemSP','C:\ProgramData\WinDate32') {
        $item = Get-Item $p -ErrorAction SilentlyContinue
        $out += "$p exists=" + (Test-Path $p) + ' len=' + $item.Length
    }
    $out += '--- processes-interesting'
    $out += (Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'TREZ|e3dbg|wscript|cscript|cmd.exe|powershell|UnRAR|schtasks|netsh|bcdedit|shutdown|Windows Compatibility' -or $_.CommandLine -match 'SystemSP|rodendron|max\.vbs|dlldll|Compatibility Agent' } | Select-Object ProcessId,ParentProcessId,Name,CommandLine | Format-List | Out-String)
    $out += '--- programfiles-top'
    $out += (Get-ChildItem 'C:\Program Files' -ErrorAction SilentlyContinue | Select-Object Name,Mode | Format-Table -AutoSize | Out-String)
    $out += (Get-ChildItem 'C:\Program Files (x86)' -ErrorAction SilentlyContinue | Select-Object Name,Mode | Format-Table -AutoSize | Out-String)
    Set-Content -Path (Join-Path $work "state-$label.txt") -Value ($out -join "`n") -Encoding UTF8
}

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

# Sustituir el payload servido por el SystemSP.rar original custodiado.
Copy-Item 'Z:\SystemSP-original.rar' 'C:\infra\data\SystemSP-original.rar' -Force
Copy-Item 'Z:\SystemSP-original.rar' 'C:\infra\data\SystemSP.rar' -Force
L('systemsp-original-staged len=' + (Get-Item 'C:\infra\data\SystemSP.rar').Length)

# Limpieza de procesos/artefactos de corridas previas.
Get-Process e3dbg,TREZ_cor_systemsp_safe,TREZ_cor_systemsp_safe_e3http,TREZ_cor_systemsp_safe_e3http_dropboxhttp -ErrorAction SilentlyContinue | Stop-Process -Force
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'dlldll|SystemSP\\SystemSP|max\.vbs|rodendron|WinStatChecking|Windows Compatibility Agent' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Get-Process gminst-infra-server -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1
Remove-Item "$env:TEMP\seksys7netsy" -Force
Remove-Item "$env:TEMP\Windows Compatibility Agent.exe" -Force
Remove-Item C:\ProgramData\TXT1,C:\ProgramData\TXT2,C:\ProgramData\archive.rar,C:\ProgramData\dlldll.bat,C:\ProgramData\dlldll.vbs -Force
Remove-Item C:\ProgramData\SystemSP,C:\ProgramData\WinDate32 -Recurse -Force
Remove-Item "C:\infra\e3dbg-$run.jsonl","C:\infra\f23-$run-sysmon.xml" -Force
L('preclean-done')

Export-State 'pre'

# Infra controlada.
Start-Process -FilePath 'C:\infra\gminst-infra-server.exe' -WorkingDirectory 'C:\infra' -WindowStyle Hidden -RedirectStandardOutput 'C:\infra\infra-stdout.log' -RedirectStandardError 'C:\infra\infra-stderr.log'
Start-Sleep 3
L('infra-started=' + ((Get-Process gminst-infra-server -ErrorAction SilentlyContinue) -ne $null))

# Cancelación temporal del reboot para poder capturar memoria/estado. No bloquea
# ningún otro comando destructivo del payload original.
$cancelCmd = '1..240 | ForEach-Object { shutdown.exe /a 2>&1 | Out-Null; Start-Sleep -Milliseconds 750 }'
Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -ArgumentList @('-NoProfile','-Command',$cancelCmd) -WindowStyle Hidden
L('shutdown-cancel-loop-started')

# Lanzamiento instrumentado.
$t0 = [DateTime]::UtcNow
Set-Content (Join-Path $work 't0.txt') $t0.ToString('o')
$jsonl = "C:\infra\e3dbg-$run.jsonl"
Start-Process -FilePath 'C:\tools\e3dbg.exe' -ArgumentList @($target, $jsonl, '90000') -WorkingDirectory 'C:\tools' -WindowStyle Hidden
L("sacrificial-target-launched t0=$($t0.ToString('o')) target=$target")

# Ventana suficiente para descarga, extracción, ejecución y comandos destructivos.
Start-Sleep 75

Export-State 'post-before-reboot'

# Manifiesto de artefactos locales pre-reboot.
$manifest = @()
foreach ($p in 'C:\ProgramData\archive.rar','C:\ProgramData\TXT1','C:\ProgramData\TXT2','C:\ProgramData\dlldll.bat','C:\ProgramData\dlldll.vbs') {
    if (Test-Path $p) { $manifest += (Get-FileHash $p -Algorithm SHA256 | ForEach-Object { "$($_.Algorithm) $($_.Hash) $p" }) }
}
if (Test-Path 'C:\ProgramData\SystemSP') {
    Get-ChildItem 'C:\ProgramData\SystemSP' -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
        $manifest += ((Get-FileHash $_.FullName -Algorithm SHA256).Hash + ' ' + $_.FullName)
    }
}
Set-Content (Join-Path $work 'artifact-manifest.txt') ($manifest -join "`n") -Encoding UTF8

# Exportación Sysmon acotada a la ventana.
$events = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1,3,5,11,12,13,22;StartTime=$t0.AddSeconds(-5)}
($events | ForEach-Object { $_.ToXml() }) -join "`n" | Set-Content -Path "C:\infra\f23-$run-sysmon.xml" -Encoding UTF8
L("sysmon-exported events=$($events.Count)")

# Resumen final.
$state = @()
$state += "t0=$($t0.ToString('o'))"
$state += "target=$target"
$state += "e3dbg_running=" + ((Get-Process e3dbg -ErrorAction SilentlyContinue) -ne $null)
$state += "trez_running=" + ((Get-CimInstance Win32_Process -Filter "Name like 'TREZ_cor_systemsp_safe%'" -ErrorAction SilentlyContinue) -ne $null)
$state += "marker=" + (Test-Path "$env:TEMP\seksys7netsy")
$state += "txt1=" + (Test-Path C:\ProgramData\TXT1)
$state += "txt2=" + (Test-Path C:\ProgramData\TXT2)
$state += "archive=" + (Test-Path C:\ProgramData\archive.rar)
$state += "systemsp=" + (Test-Path C:\ProgramData\SystemSP)
$state += "wca_temp=" + (Test-Path "$env:TEMP\Windows Compatibility Agent.exe")
$state += "jsonl_len=" + (Get-Item $jsonl -ErrorAction SilentlyContinue).Length
$state += "sysmon_events=$($events.Count)"
$state | Set-Content (Join-Path $work 'summary.txt') -Encoding UTF8
L('state-written')
Set-Content (Join-Path $work 'wrapper.log') ($log -join "`n") -Encoding UTF8
Write-Output "F23-$run-DONE"
