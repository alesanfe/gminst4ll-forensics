rule PRYSMAX_Rust_Stealer_Build
{
    meta:
        description = "Builds Rust de Prysmax v1.0.3 (zachar/maximusz) por rutas fuente, marca de salida, robo Chromium/wallets y cadena CDP"
        author = "gminst4ll-forensics"
        date = "2026-12-22"
        reference = "reports/analysis/RUST-STEALER-COMPARATIVA-20261222.md"
        confidence = "alta por combinacion; las cadenas individuales no bastan"

    strings:
        $src1 = "src/modules/credentials/browser.rs" ascii
        $src2 = "src/modules/credentials/crypto.rs" ascii
        $src3 = "src/modules/cookies.rs" ascii
        $src4 = "src/modules/wallets/mod.rs" ascii

        $brand1 = "# Prysmax Stealer Cookies v1.0.3" ascii
        $brand2 = "Prysmax_Cookies_.txt" ascii
        $brand3 = "PrysmaxCookies" ascii
        $brand4 = "Prysmax_Temp_" ascii

        $cred1 = "Wallets Found: " ascii
        $cred2 = "Archivo Local State no encontrado" ascii
        $cred3 = "Error parseando JSON de Local State: " ascii
        $cred4 = "Local State" ascii

        $cdp1 = "--remote-debugging-port=" ascii
        $cdp2 = "http://localhost:/json" ascii
        $cdp3 = "Network.getAllCookies" ascii

    condition:
        uint16(0) == 0x5A4D and filesize > 200KB and (
            (2 of ($src*) and 1 of ($brand*) and 1 of ($cred*)) or
            (2 of ($brand*) and 2 of ($cred*)) or
            (2 of ($cdp*) and 2 of ($cred*) and 1 of ($src*))
        )
}
