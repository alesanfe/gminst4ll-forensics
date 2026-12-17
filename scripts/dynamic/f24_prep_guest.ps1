# F24 prep: configura la VM para el ciclo TREZ casi-original completo.
# Modificaciones de harness (documentadas, no alteran logica del malware):
#  autologon, Sysmon en SafeBoot\Minimal, redireccion hosts, UnRAR, infra.
$ErrorActionPreference='SilentlyContinue'
$log=@(); function L($m){$script:log += ((Get-Date).ToUniversalTime().ToString('o')+' '+$m)}

# 1. hosts redirect
$hosts='C:\Windows\System32\drivers\etc\hosts'
$entries=@('127.0.0.1 reddit.com','127.0.0.1 www.reddit.com','127.0.0.1 pastebin.com','127.0.0.1 www.pastebin.com','127.0.0.1 dropbox.com','127.0.0.1 www.dropbox.com','127.0.0.1 api.telegram.org','127.0.0.1 github.com','127.0.0.1 raw.githubusercontent.com')
$cur=Get-Content $hosts; $added=0
foreach($e in $entries){if($cur -notcontains $e){Add-Content $hosts $e;$added++}}
L("hosts-added=$added"); ipconfig /flushdns | Out-Null

# 2. payload original en infra
Copy-Item 'C:\infra\SystemSP-original.rar' 'C:\infra\data\SystemSP.rar' -Force
L('systemsp-original len='+(Get-Item 'C:\infra\data\SystemSP.rar').Length)

# 3. UnRAR como precondition de victima realista
New-Item -ItemType Directory -Force -Path 'C:\Program Files\WinRAR' | Out-Null
Copy-Item 'C:\infra\support\UnRAR.exe' 'C:\Program Files\WinRAR\UnRAR.exe' -Force
L('unrar='+(Test-Path 'C:\Program Files\WinRAR\UnRAR.exe'))

# 4. autologon (harness): el ciclo safeboot necesita logon para que userinit ejecute
$wl='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $wl -Name AutoAdminLogon -Value '1'
Set-ItemProperty $wl -Name DefaultUserName -Value 'analyst'
Set-ItemProperty $wl -Name DefaultPassword -Value 'Malware2026!'
Set-ItemProperty $wl -Name AutoLogonCount -Value 99 -Type DWord
L('autologon-set')

# 5. Sysmon disponible en safe mode minimal (telemetria, no altera malware)
$svc=(Get-CimInstance Win32_Service -Filter "Name like 'Sysmon%'" | Select-Object -First 1).Name
if($svc){
  New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\$svc" -Force | Out-Null
  Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\$svc" -Name '(default)' -Value 'Service' -ErrorAction SilentlyContinue
  # valor por defecto requiere (Default); Set-ItemProperty no lo hace directo:
  reg add "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\$svc" /ve /t REG_SZ /d Service /f | Out-Null
  L("sysmon-safemode-service=$svc")
} else { L('sysmon-service-NOT-FOUND') }

# 6. limpieza de artifacts y precondiciones
Remove-Item "$env:TEMP\seksys7netsy" -Force
Remove-Item C:\ProgramData\TXT1,C:\ProgramData\TXT2,C:\ProgramData\archive.rar,C:\ProgramData\dlldll.bat,C:\ProgramData\dlldll.vbs -Force
Remove-Item C:\ProgramData\SystemSP,C:\ProgramData\WinDate32 -Recurse -Force
bcdedit /deletevalue '{default}' safeboot 2>&1 | Out-Null
L('preclean-done safeboot-removed')

# 7. estado defender/tamper protection baseline
try{$fea=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features' -Name TamperProtection).TamperProtection}catch{$fea='n/a'}
try{$rtp=(Get-MpPreference).DisableRealtimeMonitoring}catch{$rtp='n/a'}
L("tamper-protection=$fea disable-rtm=$rtp")

# 8. infra fresh
Get-Process gminst-infra-server -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1
Start-Process -FilePath 'C:\infra\gminst-infra-server.exe' -WorkingDirectory 'C:\infra' -WindowStyle Hidden -RedirectStandardOutput 'C:\infra\infra-stdout.log' -RedirectStandardError 'C:\infra\infra-stderr.log'
Start-Sleep 2
L('infra-started')
Set-Content C:\infra\f24-prep.log ($log -join "`n") -Encoding UTF8
Write-Output "F24-PREP-DONE $svc"
