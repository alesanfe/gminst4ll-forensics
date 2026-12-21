rule GMinst4ll_Clipper_Multichain_Stage2 {
    meta:
        description = "Detecta el clipper multi-chain de la cadena WCA v2026 (max.exe dentro de lulilo.rar) por conjunto de wallets del actor y regex multi-red. El bytecode PyInstaller va zlib-comprimido: efectiva sobre memoria de proceso, extracciones _MEI y el bytecode descomprimido"
        author = "Cognition AI"
        date = "2026-12-20"
        analysis_version = "1.0"
        sample = "max.exe stage2 (lulilo.rar, password roro)"
        hash = "072c02cdec1a1912a9d401bb84c343f9eaf0b6e991fa1ecbdfcaa66dde56e08c"
        reference = "reports/analysis/WCA-V2026-EVOLUTION-CLIPPER-MINER-20261220.md"

    strings:
        // Wallets del actor (destinos de reemplazo del clipboard)
        $w_btc  = "1MZuLRd8p6NiEHLCPayAw2GLDcC874kY9E" ascii
        $w_eth  = "0x880Ef41878291e1E85B4E1Bc69b1d0520fbF6E85" ascii
        $w_xmr  = "424d4ZzDsSc9eE7iedh5y6HYDPiYx2heoMojxTcFnNrnKukRpAh39BtGaTgGAJ71hYREzpwJJDBg4CejncZmwmhND5Q5EXb" ascii
        $w_doge = "D6UfraZvuHjshs9wFuGhGYgLFraod4P4oe" ascii
        $w_ltc  = "LRqbDDM4YrAkS6P6SB5ngEBBue5kZXahmH" ascii
        $w_ada  = "addr1q8lunchtfhu2rtkp80967c293vwnv6g7kup0vw6faxk9fkan9zkyvcfhtet6wpk" ascii
        $w_trx  = "TU7MHuDei1oFcyfHp4sehphagBU2WKAoeo" ascii
        $w_xrp  = "rQ9ZapLeGnCCJ8UHjB8TtXFTRvKQGzrdve" ascii

        // Regex multi-chain del clipper (huella de combinacion muy especifica)
        $r_btc  = "^(bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$" ascii
        $r_xmr  = "^[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}$" ascii
        $r_ada  = "^addr1[a-z0-9]{50,110}$" ascii
        $r_bch  = "^((bitcoincash|bchreg|bchtest):)?[qp][a-z0-9]{41}$" ascii

        // Infraestructura de exfiltracion
        $tg     = "6820575341" ascii
        $tok    = "8104772997:AAGmbZXoWnPh9wVmdRhljGHrmD4SwGes9GQ" ascii

        // Logica de clipboard
        $cb1    = "waitForNewPaste" ascii
        $cb2    = "pyperclip" ascii

    condition:
        (2 of ($w_*)) or
        (1 of ($w_*) and 2 of ($r_*)) or
        (3 of ($r_*) and any of ($cb*)) or
        ($tok and $tg) or
        ($tok and any of ($cb*))
}
