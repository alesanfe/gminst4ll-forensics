$ErrorActionPreference='SilentlyContinue'
$outdir='C:\infra\f23-final-collect'
New-Item -ItemType Directory -Force -Path $outdir | Out-Null
$t0=[DateTime]::Parse('2026-12-17T12:42:09.0000000Z').ToUniversalTime()
$state=@()
$state += 'collected_utc=' + [DateTime]::UtcNow.ToString('o')
try { $state += 'UserInit=' + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name Userinit).Userinit } catch { $state += 'UserInit=ERR' }
try { $state += 'EnableLUA=' + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA).EnableLUA } catch { $state += 'EnableLUA=ERR' }
$state += '--- RunOnceEx'; $state += (reg query 'HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnceEx' /s 2>&1 | Out-String)
$state += '--- WindowsUpdate policy'; $state += (reg query 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' /s 2>&1 | Out-String)
$state += '--- service keys'
foreach($svc in 'wuauserv','UsoSvc','BITS','WaaSMedicSvc'){$state += "$svc-key="+(Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"); if(Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"){$state += (reg query "HKLM\SYSTEM\CurrentControlSet\Services\$svc" 2>&1 | Out-String)}}
$state += '--- Defender exclusions'; $state += (reg query 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions' /s 2>&1 | Out-String)
try{$state += '--- Defender preference'; $state += (Get-MpPreference | Out-String)}catch{$state += 'Get-MpPreference unavailable'}
$state += '--- bcdedit'; $state += (bcdedit /enum '{current}' 2>&1 | Out-String)
$state += '--- reagentc'; $state += (reagentc /info 2>&1 | Out-String)
$state += '--- tasks'; $state += (schtasks /query /fo csv 2>&1 | Out-String)
$state += '--- hosts'; if(Test-Path C:\Windows\System32\drivers\etc\hosts){$state += 'hosts-sha256='+(Get-FileHash C:\Windows\System32\drivers\etc\hosts -Algorithm SHA256).Hash; $state += (Get-Content C:\Windows\System32\drivers\etc\hosts -Raw | Out-String)}
$state += '--- artifacts'
foreach($p in 'C:\ProgramData\TXT1','C:\ProgramData\TXT2','C:\ProgramData\archive.rar','C:\ProgramData\dlldll.bat','C:\ProgramData\dlldll.vbs','C:\ProgramData\SystemSP','C:\ProgramData\WinDate32','C:\Users\analyst\AppData\Local\Temp\Windows Compatibility Agent.exe'){
 $it=Get-Item $p -ErrorAction SilentlyContinue; $state += "$p exists="+(Test-Path $p)+' len='+$it.Length
 if((Test-Path $p) -and -not $it.PSIsContainer){$state += ' sha256='+(Get-FileHash $p -Algorithm SHA256).Hash}
}
$state += '--- processes'
$state += (Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine | Format-List | Out-String)
Set-Content "$outdir\final-state.txt" ($state -join "`n") -Encoding UTF8
$events=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1,3,5,11,12,13,22;StartTime=$t0.AddSeconds(-5)} -ErrorAction SilentlyContinue
($events | ForEach-Object {$_.ToXml()}) -join "`n" | Set-Content "$outdir\f23-final-sysmon.xml" -Encoding UTF8
"final_sysmon_events=$($events.Count)" | Set-Content "$outdir\final-meta.txt" -Encoding UTF8
Write-Output F23-FINAL-COLLECT-DONE
