rule GMinst4ll_Akuzativ_Zip_Bootstrapper {
    meta:
        description = "Detecta el bootstrapper akuzativ (Service Runtime Observer.exe, PyInstaller): extraccion recursiva de zips anidados desde Dropbox hacia directorio aleatorio oculto. Efectiva sobre bytecode deserializado, memoria de proceso y extracciones _MEI"
        author = "gminst4ll-forensics"
        date = "2026-12-21"
        reference = "reports/analysis/GIT-HISTORY-RECOVERY-MISSING-LINK-20261221.md"
        sample = "Service Runtime Observer.exe (8.5 MB, PyInstaller Python 3.13)"

    strings:
        $url    = "dropbox.com/scl/fi/ib4ot74r724huvdaj1cy6/nanana.zip" ascii
        $fn1    = "generate_random_dirname" ascii
        $fn2    = "recursive_zip_extraction" ascii
        $fn3    = "make_hidden" ascii
        $fn4    = "find_exe" ascii
        $name   = "akuzativ" ascii

    condition:
        $url or (3 of ($fn*) and $name) or ($name and 2 of ($fn*))
}
