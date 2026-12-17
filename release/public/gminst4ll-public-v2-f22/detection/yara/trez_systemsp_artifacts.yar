rule TREZ_SystemSP_EmbeddedBatch {
    meta:
        description = "Detecta el batch SystemSP embebido en TREZ_cor o extraido"
        author = "Cognition AI"
        date = "2026-12-15"
        analysis_version = "1.0"
        reference = "derived/lab/systemsp-neutralized/embedded_batch_full.txt"
        confidence = "high"
    strings:
        $mode1 = "sc query Themes | find" ascii
        $mode2 = "RUNNING" ascii
        $archive = "archive.rar" ascii
        $pass = "-pzoroz" ascii
        $target1 = "SystemSP" ascii
        $target2 = "max.vbs" ascii
        $safeboot = "bcdedit /set {default} safeboot minimal" ascii
        $winlogon = "CurrentVersion" ascii
        $userinit = "userinit.exe,wscript.exe" ascii
    condition:
        $mode1 and $mode2 and $archive and $pass and $target1 and $target2 and 2 of ($safeboot,$winlogon,$userinit)
}

rule TREZ_SystemSP_Downloader {
    meta:
        description = "Detecta el descargador SystemSP hardcoded de TREZ_cor"
        author = "Cognition AI"
        date = "2026-12-15"
        analysis_version = "1.0"
        confidence = "high"
    strings:
        $dropbox = "dropbox.com/scl/fi/5awp2xpk4r65t6dz0bmcu/SystemSP.rar" ascii nocase
        $paste = "pastebin.com/raw/E3s5iTTz" ascii nocase
        $archive = "archive.rar" ascii nocase
        $programdata = "PROGRAMDATA" ascii
    condition:
        uint16(0) == 0x5A4D and ($dropbox or $paste) and $archive and $programdata
}

rule TREZ_AVScan_Tasklist {
    meta:
        description = "Detecta el escaneo AV con tasklist usado como gate temprano por TREZ_cor"
        author = "Cognition AI"
        date = "2026-12-15"
        analysis_version = "1.0"
        confidence = "medium-high"
    strings:
        $tasklist = "tasklist /FO CSV /NH" ascii nocase
        $av1 = "avgnt.exe" ascii nocase
        $av2 = "avgsvc.exe" ascii nocase
        $av3 = "avastui.exe" ascii nocase
        $av4 = "avastsvc.exe" ascii nocase
    condition:
        uint16(0) == 0x5A4D and $tasklist and 3 of ($av*)
}

rule TREZ_Discord_TokenTheft {
    meta:
        description = "Detecta la logica de robo de tokens Discord/Chromium de TREZ_cor"
        author = "Cognition AI"
        date = "2026-12-15"
        analysis_version = "1.0"
        confidence = "high"
    strings:
        $regex_encrypted = "dQw4w9WgXcQ:([A-Za-z0-9+/=]+)" ascii
        $oscrypt = "os_crypt" ascii nocase
        $enckey = "encrypted_key" ascii nocase
        $localstate = "Local State" ascii nocase
        $leveldb = "leveldb" ascii nocase
        $discord = "discord" ascii nocase
        $dpapi = "CryptUnprotectData" ascii nocase
    condition:
        uint16(0) == 0x5A4D and $regex_encrypted and 4 of ($oscrypt,$enckey,$localstate,$leveldb,$discord,$dpapi)
}
