rule PulsarRAT_Deobfuscated_Strings {
    meta:
        description = "Detecta Pulsar RAT v1.6.6.0 por strings desofuscados con de4dot"
        author = "Malware Analyst"
        date = "2026-06-12"
        analysis_version = "1.0"
        sample = "appy.exe (beket.rar)"
        hash = "5b20cb36abbacc69ee5d0c7008f1ad081db2767625659b4bb8eba6ecc511bd2a"
        reference = "Analisis de4dot appy.exe"

    strings:
        $antivm1 = "PortConnectionAntiVM" wide
        $antivm2 = "ProcessDebugPort" wide
        $antivm3 = "ProcessExceptionPort" wide
        $c2_1    = "connectedClient" wide
        $c2_2    = "serverCertificate" wide
        $c2_3    = "DOMAIN_PASSWORD" wide
        $c2_4    = "EncryptedPassword" wide
        $crypto  = "BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO" wide
        $obf1    = "x9lmnrXpyOpjkOzqZhj0yg1yripd" wide
        $obf2    = "KM4R1EqIPoqFwt1z6n5HlvUnv7nJa" wide
        $obf3    = "VgZ2El2H8H4iPQfAZgKz2s6d" wide

    condition:
        uint16(0) == 0x5A4D and (
            2 of ($antivm*) or
            2 of ($c2_*) or
            $crypto or
            2 of ($obf*)
        )
}
