rule PulsarRAT_AES_GCM_Config {
    meta:
        description = "Detecta Pulsar RAT v1.6.6.0 por nonces AES-GCM de config C2"
        author = "Malware Analyst"
        date = "2026-06-12"
        analysis_version = "1.0"
        sample = "appy.exe (beket.rar)"
        hash = "5b20cb36abbacc69ee5d0c7008f1ad081db2767625659b4bb8eba6ecc511bd2a"
        reference = "Analisis estatico appy.exe (beket.rar)"

    strings:
        $nonce1 = { BC A1 E4 45 34 EB 95 84 94 76 9C 76 }
        $nonce2 = { A1 27 33 90 49 22 64 E2 1B C1 FF 3C }
        $field_enc_key = "FUeRrUAjh9FA" wide
        $field_sig     = "L6kE5zXkE8"   wide
        $field_tag     = "sfRGNA2Id1TUuxp" wide
        $method_antivm = "bRka9Mxr9TWSzm6S22qRIoP0K" wide
        $ns_obfusc     = "szgxkqqyqlqtnfcghslo" wide
        $str_pulsar    = "Pulsar.Client.Properties.Resources"

    condition:
        uint16(0) == 0x5A4D and (
            any of ($nonce*) or
            2 of ($field_enc_key, $field_sig, $field_tag, $method_antivm, $ns_obfusc) or
            $str_pulsar
        )
}
