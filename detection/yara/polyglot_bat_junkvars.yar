rule GMinst4ll_Polyglot_Bat_Junk_Variables {
    meta:
        description = "Detecta batch scripts poliglota/ofuscados del ecosistema GMinst4ll (PROMOTIO.BAT, maximusz.bat y derivados) por densidad anomala de variables basura de nombre largo (%[A-Za-z]{20,}%) usadas para romper firmas estaticas"
        author = "gminst4ll-forensics"
        date = "2026-12-21"
        reference = "reports/analysis/OSINT-REFRESH-20261220.md"

    strings:
        $junk   = /%[A-Za-z]{20,}%/ ascii
        $set    = /set [A-Za-z]{15,}=/ ascii
        $bat1   = "@echo off" ascii
        $cmd1   = "cmd.exe" ascii

    condition:
        filesize < 2MB and #junk >= 5 and (1 of ($bat*) or $cmd1 or #set >= 3)
}
