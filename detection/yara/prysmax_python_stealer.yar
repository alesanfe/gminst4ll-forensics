rule PRYSMAX_Python_Stealer_Core
{
    meta:
        description = "Prysmax Python stealer recuperado de x3imvjlb; efectiva sobre payload desenvuelto, memoria o extracciones, no sobre el contenedor comprimido"
        author = "gminst4ll-forensics"
        date = "2026-12-22"
        reference = "reports/analysis/X3IMVJLB-LOADER-ANALYSIS-20261222.md"
        sample = "x3imvjlb.exe payload final eff4ff8bd116eb7afa77e5f49bd599d735e23c7173d471856939b70d1a28b5f8"
        confidence = "alta por combinacion de capacidades; el lema es especifico de familia"

    strings:
        $motto = ":: prysmax is the best st3al3r ev3r ::" ascii

        $fn1 = "def gWsUrl" ascii
        $fn2 = "def kSt" ascii

        $cdp1 = "Network.getAllCookies" ascii
        $cdp2 = "--remote-debugging-port=" ascii
        $cdp3 = "--remote-allow-origins=*" ascii

        $cred1 = "Login Data" ascii
        $cred2 = "Local State" ascii
        $cred3 = "CryptUnprotectData" ascii
        $cred4 = "moz_cookies" ascii

        $ext1 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii
        $ext2 = "ejbalbakoplchlghecdalmeeeajnimhm" ascii
        $ext3 = "mcohilncbfahbmgdjkbpemcciiolgcge" ascii

        $exf1 = "api.ipify.org" ascii
        $exf2 = "sendDocument" ascii

    condition:
        ($motto and 1 of ($cdp*)) or
        (2 of ($cdp*) and 2 of ($cred*) and 1 of ($ext*) and 1 of ($exf*)) or
        (2 of ($fn*) and 2 of ($cdp*) and 1 of ($exf*))
}
