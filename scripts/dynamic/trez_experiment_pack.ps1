# Experimento desacoplado TREZ — se ejecuta detached en el guest.
# Logging incremental tras cada micro-paso: si algo cuelga, el log delata dónde.
# No depende del canal guestcontrol una vez lanzado.
$ErrorActionPreference = 'SilentlyContinue'
$LogFile = 'C:\infra\experiment.log'
[IO.File]::WriteAllText($LogFile, "")
function L($m) {
    $line = (Get-Date).ToUniversalTime().ToString('HH:mm:ss.fff') + ' ' + $m
    [IO.File]::AppendAllText($LogFile, $line + "`n")
}

L('EXPERIMENT-START')

# Fase 0: limpieza
Get-Process TREZ_cor_systemsp_safe -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item "$env:TEMP\seksys7netsy" -Force
L('cleanup-done')

# Fase 1: baseline Defender
$mp = Get-Process MsMpEng -ErrorAction SilentlyContinue
$mpCpu0 = 0; if ($mp) { $mpCpu0 = $mp.CPU }
L("baseline msmpeng-cpu=$mpCpu0")

# Fase 2: lanzar TREZ y monitorizar
Start-Process -FilePath 'C:\tools\TREZ_cor_systemsp_safe.exe' -WorkingDirectory 'C:\tools'
$t0 = [DateTime]::UtcNow
L("trez-launched t0=$($t0.ToString('HH:mm:ss'))")

$relaunchDone = $false
foreach ($i in 1..12) {
    Start-Sleep 15
    $p = Get-Process TREZ_cor_systemsp_safe -ErrorAction SilentlyContinue
    if ($p) { $cpu = $p.CPU; $th = $p.Threads.Count; $ws = [math]::Round($p.WorkingSet64 / 1MB) } else { $cpu = -1; $th = 0; $ws = 0 }
    $mpNow = Get-Process MsMpEng -ErrorAction SilentlyContinue
    $mpCpu = 0; if ($mpNow) { $mpCpu = [math]::Round($mpNow.CPU, 1) }
    $marker = Test-Path "$env:TEMP\seksys7netsy"
    $hits = 0
    if (Test-Path 'C:\infra\logs\infra_hits.log') {
        $hits = (Select-String -Path 'C:\infra\logs\infra_hits.log' -Pattern 'reddit|pastebin|dropbox|telegram|github' -ErrorAction SilentlyContinue).Count
    }
    L("loop$i trez-cpu=$cpu threads=$th ws-mb=$ws msmpeng-cpu=$mpCpu marker=$marker campaign-hits=$hits")

    # Remediación: si 0 CPU tras 4 loops (~60s), probar desactivar RTP con timeout
    if (-not $relaunchDone -and $i -eq 4 -and $cpu -eq 0) {
        L('REMEDIATION: trez 0-cpu persistente, intentando disable-RTP')
        $job = Start-Job -ScriptBlock { Set-MpPreference -DisableRealtimeMonitoring $true }
        $done = Wait-Job $job -Timeout 30
        if ($done) { L('disable-rtp-ok') } else { L('disable-rtp-timeout'); Stop-Job $job }
        Get-Process TREZ_cor_systemsp_safe -ErrorAction SilentlyContinue | Stop-Process -Force
        Remove-Item "$env:TEMP\seksys7netsy" -Force
        Start-Sleep 2
        Start-Process -FilePath 'C:\tools\TREZ_cor_systemsp_safe.exe' -WorkingDirectory 'C:\tools'
        L('trez-relaunched-post-remediation')
        $relaunchDone = $true
    }
    if ($marker -or $hits -gt 0) { L('CHAIN-ACTIVITY-DETECTED'); break }
}

# Fase 3: exportar evidencia Defender con wevtutil (exe plano, no cuelga)
wevtutil qe "Microsoft-Windows-Windows Defender/Operational" /q:"*[System[TimeCreated[timediff(@SystemTime) <= 3600000]]]" /f:text /c:30 > 'C:\infra\defender-events.txt' 2>&1
L('defender-events-exported')

# Fase 4: exportar Sysmon EID 1/3/22 de la ventana (detached: si cuelga no importa)
$start = [DateTime]::UtcNow.AddMinutes(-30)
$events = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1,3,22;StartTime=$start} -ErrorAction SilentlyContinue
$xml = ($events | ForEach-Object { $_.ToXml() }) -join "`n"
[IO.File]::WriteAllText('C:\infra\experiment-sysmon.xml', $xml)
L("sysmon-exported events=$($events.Count)")

# Fase 5: estado final
$p = Get-Process TREZ_cor_systemsp_safe -ErrorAction SilentlyContinue
if ($p) { L("final trez-cpu=$($p.CPU) threads=$($p.Threads.Count)") } else { L('final trez-exited') }
L('EXPERIMENT-DONE')
