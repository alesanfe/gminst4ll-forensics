rule GMinst4ll_Stealer {
    meta:
        description = "Detecta GMinst4ll InfoStealer/Loader (stage-1 TREZ_cor)"
        author = "Malware Analyst"
        date = "2026-06-11"
        analysis_version = "1.1"
        sample = "GMinst4ll 2.03.rar"
        hash1 = "d70c31b02f88ad239507c47c9fbde3353b5b93b6892e48bf5ba25322aa667e77"
        hash2 = "a75def5353a7d9cb08949f144bebcdb894650ff75c941d9713eb40433c9d580a"
        reference = "Análisis GMinst4ll 2.03.rar"
        // v1.0 matched "wscript.exe"/"TREZ_cor" as OR -> massive FPs.
        // Now every indicator is unique and the condition requires
        // >=2 strong indicators (or 1 strong + 1 weak).
        yara_fp_rate = "validated against tests/yara/negative corpus"

    strings:
        // Campaign-unique indicators (each strong on its own)
        $uniq_url1 = "pastebin.com/raw/FgUMQ9vE" nocase
        $uniq_url2 = "pastebin.com/raw/E3s5iTTz" nocase
        $uniq_url3 = "dropbox.com/scl/fi/5awp2xpk4r65t6dz0bmcu/SystemSP.rar" nocase
        $uniq_token = "7675556882:AAFmXL2ulANf1nvaIiWfB6rSypRdsGFqrtU" nocase
        $uniq_mutex = "Global\\{TOKEN-EX-}" nocase
        $uniq_path1 = "%PROGRAMDATA%\\SystemSP\\SystemSP\\max.vbs" nocase
        // Support indicators (weak: only count together with a strong one)
        $weak_name = "TREZ_cor" nocase
        $weak_vbs = ".vbs" nocase
        $weak_script = "wscript.exe" nocase

    condition:
        uint16(0) == 0x5A4D and (
            2 of ($uniq_*)
            or (1 of ($uniq_*) and 1 of ($weak_*))
        )
}
