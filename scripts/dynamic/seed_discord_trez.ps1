$ErrorActionPreference = 'Continue'
$out = 'C:\infra\logs\seedexp.log'
"=== seedexp start $(Get-Date -Format o)" | Out-File $out -Encoding utf8

# 1. Limpiar solo marcadores/artefactos de laboratorio de iteraciones previas.
Remove-Item 'C:\ProgramData\TXT1','C:\ProgramData\TXT2','C:\ProgramData\archive.rar' -Force -ErrorAction SilentlyContinue
Remove-Item "$env:TEMP\seksys7netsy" -Force -ErrorAction SilentlyContinue
Remove-Item 'C:\ProgramData\SystemSP' -Recurse -Force -ErrorAction SilentlyContinue
'markers cleaned' | Out-File $out -Append

# 2. Verificar infraestructura y Sysmon antes de lanzar.
$infra = Get-CimInstance Win32_Process -Filter "Name='gminst-infra-server.exe'" -ErrorAction SilentlyContinue
if (-not $infra) { 'INFRA NOT RUNNING' | Out-File $out -Append } else { "infra pid $($infra.ProcessId)" | Out-File $out -Append }
$sm = (Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status
"sysmon: $sm" | Out-File $out -Append
"baseline infra log bytes $((Get-Item 'C:\infra\logs\infra_hits.log' -ErrorAction SilentlyContinue).Length)" | Out-File $out -Append

# 3. Sembrar una clave maestra Chromium/Discord protegida con DPAPI y un token AES-GCM realista.
Add-Type -AssemblyName System.Security
$key = [Convert]::FromBase64String('T/HjrXWAIjDkNLzb5ZSA0R2bUqaFnBz+4wEnS7dloJ4=')
$prot = [System.Security.Cryptography.ProtectedData]::Protect($key, $null, 'CurrentUser')
$enckey = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('DPAPI') + $prot)
$dd = Join-Path $env:APPDATA 'discord\Local Storage\leveldb'
New-Item -ItemType Directory -Force $dd | Out-Null
$ls = @{ os_crypt = @{ encrypted_key = $enckey } } | ConvertTo-Json -Compress
Set-Content (Join-Path $env:APPDATA 'discord\Local State') $ls -Encoding ASCII

# Payload validado: base64(nonce12 || ciphertext||tag) tras el prefijo dQw4w9WgXcQ:.
# Descifra con la clave sembrada a un token Discord/JWT sintético de laboratorio.
$tokenLine = 'dQw4w9WgXcQ:MoiV4jlDxHJ4uoHFqi6mlCaIOza7AZQUkKwg80q7p7LPf0LIa5E0f2i9zO/2dSoWHqUd5rHbKDPBbNQLutRPMVslw/OZ9MCYhR/JUsBgU6RNvH7Vei3QIok='
$tokenLineV10 = 'djEw4jlDxHJ4uoHFqi6mYH92M9cIbcfu9HI6qQgolrqLH12boRltmSp5Gaeonb1uT3EHvG4ZzuvVhoY+aVUxWHC97B1M2vnjcj9ChaAsMs/aPdTzULpqI8GjBQ=='
$plainToken = 'MTIzNDU2Nzg5MDEyMzQ1Njc4.XayFFdQ.kxHpjv8wjnMxASBFqBoXypJLBLG'
$logcontent = "`x00`x01leveldb log fake header padding........ token: `"$tokenLine`" trailing`x00`x01 tokenV10: `"$tokenLineV10`" plaintext: `"$plainToken`" end"
[System.IO.File]::WriteAllText((Join-Path $dd '000005.log'), $logcontent)
"seeded key+token, enckey len $($enckey.Length)" | Out-File $out -Append

# 4. Lanzar la variante TREZ de laboratorio ya neutralizada/parcheada.
Start-Process 'C:\tools\TREZ_cor_systemsp_safe.exe'
"trez launched $(Get-Date -Format o)" | Out-File $out -Append

# 5. Monitorizar 240 segundos sin interferir.
1..24 | ForEach-Object {
    Start-Sleep 10
    $procs = (Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'TREZ|UnRAR|wscript|cmd|powershell|7z|WinRAR' } | ForEach-Object { "$($_.Name):$($_.ProcessId)" }) -join ','
    $files = (Get-ChildItem 'C:\ProgramData\TXT1','C:\ProgramData\TXT2','C:\ProgramData\archive.rar' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name)=$($_.Length)" }) -join ','
    $sp = Test-Path 'C:\ProgramData\SystemSP\SystemSP\max.vbs'
    $hits = (Get-Item 'C:\infra\logs\infra_hits.log' -ErrorAction SilentlyContinue).Length
    "t+$(($_) * 10)s procs[$procs] files[$files] maxvbs=$sp infra_bytes=$hits" | Out-File $out -Append
}
'=== seedexp end' | Out-File $out -Append
