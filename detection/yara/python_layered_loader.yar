rule PYLOADER_MarshalB64Zlib_Loader
{
    meta:
        description = "Loader Python de capas: exec(marshal.loads(zlib.decompress(b64decode(...)))) - familia x3imvjlb/wlt56"
        reference = "reports/analysis/X3IMVJLB-LOADER-ANALYSIS-20261222.md"
        confidence = "alta en combinacion"
        date = "2026-12-22"
    strings:
        $n_marshal = "marshal" ascii
        $n_loads = "loads" ascii
        $n_b64 = "b64decode" ascii
        $n_zlib = "decompress" ascii
        $n_exec = "exec" ascii
        $n_bytemap = "encrypted" ascii
        $pyz_magic = "PYZ\x00" ascii
        $mei = "MEI\x0c\x0b\x0a\x0b\x0e" ascii
    condition:
        4 of ($n_*) and ($pyz_magic or $mei or filesize < 25MB)
}

rule PYLOADER_ByteMapExec_Stage2
{
    meta:
        description = "Segunda capa byte-map (BAJA confianza aislada: palabras genericas; valida sobre contenido extraido)"
        reference = "reports/analysis/X3IMVJLB-LOADER-ANALYSIS-20261222.md"
        date = "2026-12-22"
    strings:
        $a = "encrypted" ascii
        $b = "map" ascii
        $c = "lambda" ascii
        $d = "range" ascii
        $e = "bytes" ascii
    condition:
        all of them and (@a < 2048 or filesize < 8192) and #a == 1
        // nota: regla de apoyo — las palabras son genericas; usar solo junto a
        // PYLOADER_MarshalB64Zlib_Loader o sobre contenido ya extraido
}
