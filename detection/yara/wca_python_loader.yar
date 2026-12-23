rule WCA_Python_Dropper_Common
{
    meta:
        description = "Dropper Python WCA/kamzat por la cadena start.zip zoro, flag patchupdate411 y descarga de appy.exe; efectiva sobre marshal desenvuelto, memoria o extracciones"
        author = "gminst4ll-forensics"
        date = "2026-12-22"
        reference = "reports/analysis/WCA-MARSHAL-PROFILE-20261222.md"
        confidence = "alta por combinacion de artefactos y URL de campaña"

    strings:
        $flag = "patchupdate411.flag" ascii
        $zip = "start.zip" ascii
        $pass = "zoro" ascii
        $appy = "https://github.com/boycots563/wlt56/raw/main/appy.exe" ascii
        $observer = "Process Guard Runtime Observer.exe" ascii
        $dropbox = "www.dropbox.com/scl/fi/6a2vcfj0buo9uzl64j8ql/start.zip" ascii

    condition:
        $flag and $appy and 2 of ($zip, $pass, $observer, $dropbox)
}


rule WCA_Python_Loader_GPU_Persistence
{
    meta:
        description = "Windows Compatibility Agent Python 3.14: perfilado GPU/mineria, tampering Defender y persistencia WinCompUpdate; efectiva sobre marshal desenvuelto, memoria o extracciones"
        author = "gminst4ll-forensics"
        date = "2026-12-22"
        reference = "reports/analysis/WCA-MARSHAL-PROFILE-20261222.md; reports/analysis/WCA-V2026-EVOLUTION-CLIPPER-MINER-20261220.md"
        sample = "Windows Compatibility Agent.exe payload max d833ae70ba10cc76f60ba78e6a1c01cadf3aed39bde33f18a33c135e4d921e15"
        confidence = "alta por combinacion de persistencia, exclusiones Defender y GPU/mining"

    strings:
        $flag = "patchupdate411.flag" ascii

        $persist1 = "WinCompUpdateTask" ascii
        $persist2 = "WinCompUpdate.vbs" ascii
        $persist3 = "SystemHostSvc" ascii
        $persist4 = "System Host Service System Host Service.exe" ascii

        $defender1 = "Add-MpPreference" ascii
        $defender2 = "ExclusionProcess" ascii

        $mine1 = "wildrig.exe" ascii
        $mine2 = "Win32_VideoController" ascii
        $mine3 = "SUPPORTED_GPUS" ascii
        $mine4 = "SUB_VIDEO VIDEOIDLE 0" ascii

        $stage1 = "lulilo.rar" ascii
        $stage2 = "roro" ascii
        $stage3 = "Process Guard Runtime System.exe" ascii

    condition:
        $flag and 2 of ($persist*) and 2 of ($defender*, $mine*) and 1 of ($stage*)
}


rule WCA_Host_AntiForensics_Downloader
{
    meta:
        description = "Windows Compatibility Agent Host Python 3.14: limpieza anti-forense TEMP/Prefetch, DNS Google y descarga elevada de Windows Compatibility Agent.exe"
        author = "gminst4ll-forensics"
        date = "2026-12-22"
        reference = "reports/analysis/WCA-HOST-MARSHAL-PROFILE-20261222.md"
        sample = "Windows_Compatibility_Agent_Host.exe payload max 093fce0851be5e1806ec6d83196c92b01ee9e4525c9d5a469d461384c00b4328"
        confidence = "alta por combinacion de anti-forense, DNS y URL de la siguiente etapa"

    strings:
        $prefetch = "Prefetch" ascii
        $dns_cmd = "netsh interface ip set dns" ascii
        $dns_ip = "8.8.8.8" ascii
        $download = "https://github.com/boycots563/wlt56/raw/main/Windows%20Compatibility%20Agent.exe" ascii
        $flag = "patchupdate411.flag" ascii
        $observer = "Process Guard Runtime Observer.exe" ascii
        $edge_tasks = "MicrosoftEdgeUpdateTaskMachine" ascii

    condition:
        $prefetch and $dns_cmd and $dns_ip and $download and 1 of ($flag, $observer, $edge_tasks)
}
