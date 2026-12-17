# Auditoría de datos sensibles para publicación — P3-016

Generado UTC: `2026-12-16T15:02:39+00:00`
Ámbito: `git tracked files`

**Importante:** este informe no copia valores sensibles en claro. `value_sha256_16` es una huella truncada del valor encontrado; usar archivo/línea para revisar el original en la zona restringida.

## Resumen

- Archivos considerados: 269
- Archivos de texto escaneados: 217
- Archivos binarios/grandes omitidos del escaneo textual: 52

| Severidad | Hallazgos |
|---|---:|
| critical | 14 |
| high | 67 |
| medium | 144 |

| Categoría | Hallazgos |
|---|---:|
| archive_or_barrier_password | 34 |
| dead_drop_url | 40 |
| direct_payload_url | 53 |
| email_address | 28 |
| live_malware_sample | 9 |
| personal_or_operator_handle | 6 |
| telegram_bot_endpoint | 7 |
| telegram_bot_token | 5 |
| telegram_chat_id | 7 |
| third_party_binary_tool | 19 |
| windows_user_path | 17 |

## Hallazgos por archivo

| Archivo | Hallazgos |
|---|---:|
| `README.md` | 10 |
| `detection/iocs/urls.csv` | 11 |
| `detection/stix/stix_bundle.json` | 11 |
| `detection/yara/gminst4ll_stealer.yar` | 1 |
| `docs/01_INFORME_PRINCIPAL_GMINST4LL.md` | 7 |
| `docs/02_BITACORA_FASES_GMINST4LL.md` | 15 |
| `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 15 |
| `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 15 |
| `docs/05_PENDIENTES_Y_PLAN_GMINST4LL.md` | 5 |
| `docs/06_METADATOS_ANALISIS_TXT_GMINST4LL.md` | 3 |
| `docs/08_MATRIZ_CAPACIDADES.md` | 2 |
| `docs/backlog/Backlog_GMinst4ll_Forensics_v2_por_fases.md` | 8 |
| `docs/backlog/Backlog_maestro_GMinst4ll_Forensics.md` | 1 |
| `docs/backlog/V2-ESTADO-INICIAL.md` | 2 |
| `malware_samples/github_c2/Windows_Compatibility_Agent.exe` | 1 |
| `malware_samples/github_c2/Windows_Compatibility_Agent.exe_strings.txt` | 1 |
| `malware_samples/github_c2/Windows_Compatibility_Agent_Host.exe` | 1 |
| `malware_samples/github_c2/kamzat.exe` | 1 |
| `malware_samples/github_c2/kamzat.exe_strings.txt` | 1 |
| `malware_samples/github_c2/postevak.exe` | 1 |
| `malware_samples/github_c2/postevak.exe_strings.txt` | 1 |
| `malware_samples/gminst4ll/GMinst4ll 2.03.rar` | 1 |
| `malware_samples/gminst4ll/GMinst4ll_analysis.txt` | 1 |
| `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 25 |
| `malware_samples/gminst4ll/archive_rar_analisis.txt` | 1 |
| `malware_samples/gminst4ll/ips_dominios_analisis.txt` | 4 |
| `malware_samples/gminst4ll/p4_reddit_pastebin_analisis.txt` | 3 |
| `malware_samples/gminst4ll/telegram_analisis.txt` | 1 |
| `malware_samples/pulsar_rat/appy_patched.exe.enc` | 1 |
| `malware_samples/pulsar_rat/beket.rar` | 1 |
| `malware_samples/rust_executables/appy.exe` | 1 |
| `malware_samples/rust_executables/appy.exe_strings.txt` | 1 |
| `malware_samples/systemsp/SystemSP.rar` | 1 |
| `malware_samples/systemsp/SystemSP_analysis.txt` | 1 |
| `malware_samples/systemsp/rodendron.vbs_strings.txt` | 1 |
| `reports/INFORME-FINAL-GMINST4LL.md` | 1 |
| `reports/analysis/DINAMICO-INFRA-DEADDROP.md` | 9 |
| `reports/analysis/EXTRACCION-RAR.md` | 1 |
| `reports/analysis/PDF-Y-PERFIL.md` | 2 |
| `reports/analysis/PULSAR-NET.md` | 1 |
| `reports/analysis/PYINSTALLER-PAYLOADS.md` | 7 |
| `reports/analysis/SIGMA-SYSMON-VALIDATION.md` | 1 |
| `reports/analysis/SYSTEMSP-ANALISIS.md` | 1 |
| `reports/analysis/TIMELINE-F14-UNIFICADO.md` | 1 |
| `reports/analysis/TIMELINE-Y-OSINT.md` | 2 |
| `reports/analysis/TREZ-DEADDROP-FALLBACK.md` | 2 |
| `reports/analysis/TREZ-E3-GATE-STATIC-20261216.md` | 1 |
| `reports/analysis/TREZ_COR-RUST.md` | 1 |
| `reports/analysis/TRIAGE-V2-F02F03.md` | 2 |
| `reports/analysis/sigma-sysmon-validation.json` | 1 |
| `scripts/dynamic/backup.ps1` | 1 |
| `scripts/dynamic/gminst_infra_server.py` | 2 |
| `scripts/dynamic/send_patched.ps1` | 1 |
| `scripts/dynamic/vbox_guest.py` | 1 |
| `scripts/static/triage_enrich.py` | 1 |
| `scripts/static/update_iocs_stix.py` | 4 |
| `scripts/utils/verify_appy_patched_enc.py` | 1 |
| `tools/de4dot-cex.zip` | 1 |
| `tools/de4dot-cex/LICENSES/LICENSE.QuickLZ.txt` | 1 |
| `tools/de4dot-cex/LICENSES/LICENSE.de4dot.txt` | 2 |
| `tools/de4dot-cex/LICENSES/LICENSE.dnlib.txt` | 2 |
| `tools/de4dot-cex/LICENSES/LICENSE.lzmat.txt` | 1 |
| `tools/de4dot-cex/Test.Rename.Dll.dll` | 1 |
| `tools/de4dot-cex/Test.Rename.exe` | 1 |
| `tools/de4dot-cex/bin/AssemblyData.dll` | 1 |
| `tools/de4dot-cex/bin/AssemblyServer-CLR20-x64.exe` | 1 |
| `tools/de4dot-cex/bin/AssemblyServer-CLR20.exe` | 1 |
| `tools/de4dot-cex/bin/AssemblyServer-CLR40-x64.exe` | 1 |
| `tools/de4dot-cex/bin/AssemblyServer-CLR40.exe` | 1 |
| `tools/de4dot-cex/bin/AssemblyServer-x64.exe` | 1 |
| `tools/de4dot-cex/bin/AssemblyServer.exe` | 1 |
| `tools/de4dot-cex/bin/BeaEngine.dll` | 1 |
| `tools/de4dot-cex/bin/LinqBridge.dll` | 1 |
| `tools/de4dot-cex/bin/de4dot.blocks.dll` | 1 |
| `tools/de4dot-cex/bin/de4dot.code.dll` | 1 |
| `tools/de4dot-cex/bin/de4dot.cui.dll` | 1 |
| `tools/de4dot-cex/bin/de4dot.mdecrypt.dll` | 1 |
| `tools/de4dot-cex/bin/dnlib.dll` | 1 |
| `tools/de4dot-cex/de4dot-x64.exe` | 1 |
| `tools/de4dot-cex/de4dot.exe` | 1 |

## Detalle accionable

| Severidad | Categoría | Archivo | Primera línea | Ocurrencias | Huella | Acción recomendada |
|---|---|---|---:|---:|---|---|
| critical | live_malware_sample | `malware_samples/github_c2/Windows_Compatibility_Agent.exe` | — | 1 | `—` | Excluir del release público; conservar solo en evidencia restringida con control de acceso y aviso de manipulación. |
| critical | live_malware_sample | `malware_samples/github_c2/Windows_Compatibility_Agent_Host.exe` | — | 1 | `—` | Excluir del release público; conservar solo en evidencia restringida con control de acceso y aviso de manipulación. |
| critical | live_malware_sample | `malware_samples/github_c2/kamzat.exe` | — | 1 | `—` | Excluir del release público; conservar solo en evidencia restringida con control de acceso y aviso de manipulación. |
| critical | live_malware_sample | `malware_samples/github_c2/postevak.exe` | — | 1 | `—` | Excluir del release público; conservar solo en evidencia restringida con control de acceso y aviso de manipulación. |
| critical | live_malware_sample | `malware_samples/gminst4ll/GMinst4ll 2.03.rar` | — | 1 | `—` | Excluir del release público; conservar solo en evidencia restringida con control de acceso y aviso de manipulación. |
| critical | live_malware_sample | `malware_samples/pulsar_rat/appy_patched.exe.enc` | — | 1 | `—` | Excluir del release público; conservar solo en evidencia restringida con control de acceso y aviso de manipulación. |
| critical | live_malware_sample | `malware_samples/pulsar_rat/beket.rar` | — | 1 | `—` | Excluir del release público; conservar solo en evidencia restringida con control de acceso y aviso de manipulación. |
| critical | live_malware_sample | `malware_samples/rust_executables/appy.exe` | — | 1 | `—` | Excluir del release público; conservar solo en evidencia restringida con control de acceso y aviso de manipulación. |
| critical | live_malware_sample | `malware_samples/systemsp/SystemSP.rar` | — | 1 | `—` | Excluir del release público; conservar solo en evidencia restringida con control de acceso y aviso de manipulación. |
| critical | telegram_bot_token | `detection/yara/gminst4ll_stealer.yar` | 21 | 1 | `3807bc813bddb317` | Redactar el token completo en público; conservarlo solo como IoC restringido si sigue siendo necesario. |
| critical | telegram_bot_token | `docs/02_BITACORA_FASES_GMINST4LL.md` | 417 | 1 | `3807bc813bddb317` | Redactar el token completo en público; conservarlo solo como IoC restringido si sigue siendo necesario. |
| critical | telegram_bot_token | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 245 | 2 | `3807bc813bddb317` | Redactar el token completo en público; conservarlo solo como IoC restringido si sigue siendo necesario. |
| critical | telegram_bot_token | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 435 | 1 | `3807bc813bddb317` | Redactar el token completo en público; conservarlo solo como IoC restringido si sigue siendo necesario. |
| critical | telegram_bot_token | `scripts/dynamic/gminst_infra_server.py` | 28 | 1 | `3807bc813bddb317` | Redactar el token completo en público; conservarlo solo como IoC restringido si sigue siendo necesario. |
| high | direct_payload_url | `README.md` | 187 | 1 | `32657601a8b6fe50` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `README.md` | 231 | 1 | `a596266ac0c59512` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `README.md` | 232 | 1 | `656a31df55b47cce` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `detection/iocs/urls.csv` | 4 | 1 | `3044a862aab66599` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `detection/iocs/urls.csv` | 8 | 1 | `ca3285ac921a68bc` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `detection/iocs/urls.csv` | 10 | 1 | `a4fa6acd72754ec3` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `detection/iocs/urls.csv` | 11 | 1 | `28de8a95bb1ff22a` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `detection/iocs/urls.csv` | 12 | 1 | `ddb65307c796c244` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `detection/stix/stix_bundle.json` | 238 | 1 | `a596266ac0c59512` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `detection/stix/stix_bundle.json` | 302 | 1 | `656a31df55b47cce` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `detection/stix/stix_bundle.json` | 702 | 1 | `a52406489e44b3ba` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `detection/stix/stix_bundle.json` | 724 | 1 | `5b3a5671ba1ce50d` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `detection/stix/stix_bundle.json` | 746 | 1 | `0a7c7b4f5779b81c` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/01_INFORME_PRINCIPAL_GMINST4LL.md` | 139 | 2 | `a596266ac0c59512` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/01_INFORME_PRINCIPAL_GMINST4LL.md` | 238 | 1 | `4e6687735d8305c7` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/02_BITACORA_FASES_GMINST4LL.md` | 396 | 1 | `372718c2b2a22ec2` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/02_BITACORA_FASES_GMINST4LL.md` | 413 | 2 | `a596266ac0c59512` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/02_BITACORA_FASES_GMINST4LL.md` | 547 | 1 | `4e6687735d8305c7` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/02_BITACORA_FASES_GMINST4LL.md` | 620 | 1 | `32657601a8b6fe50` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/02_BITACORA_FASES_GMINST4LL.md` | 636 | 1 | `e64757a2066d8a1e` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/02_BITACORA_FASES_GMINST4LL.md` | 789 | 1 | `16715851f33dbe08` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 215 | 1 | `16715851f33dbe08` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 219 | 1 | `7d958edc7ed99fbe` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 694 | 4 | `656a31df55b47cce` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 695 | 1 | `a52406489e44b3ba` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 696 | 1 | `32657601a8b6fe50` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 697 | 1 | `09e99bef913e114f` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 935 | 1 | `a596266ac0c59512` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 128 | 4 | `7d958edc7ed99fbe` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 458 | 1 | `16715851f33dbe08` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 471 | 1 | `a596266ac0c59512` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 668 | 2 | `656a31df55b47cce` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 703 | 2 | `32657601a8b6fe50` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 849 | 1 | `a52406489e44b3ba` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/05_PENDIENTES_Y_PLAN_GMINST4LL.md` | 226 | 1 | `4e6687735d8305c7` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/backlog/Backlog_GMinst4ll_Forensics_v2_por_fases.md` | 563 | 1 | `4a3af8bb9235005f` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/backlog/Backlog_GMinst4ll_Forensics_v2_por_fases.md` | 566 | 1 | `6b2fcd52cfc8a2dd` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/backlog/Backlog_GMinst4ll_Forensics_v2_por_fases.md` | 577 | 1 | `b818a5d64bb7d092` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `docs/backlog/Backlog_GMinst4ll_Forensics_v2_por_fases.md` | 578 | 1 | `80af7c34fc2fdbc8` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 2131 | 1 | `5b3a5671ba1ce50d` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `malware_samples/gminst4ll/ips_dominios_analisis.txt` | 11 | 1 | `5b3a5671ba1ce50d` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `malware_samples/systemsp/rodendron.vbs_strings.txt` | 10 | 1 | `656a31df55b47cce` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `reports/analysis/DINAMICO-INFRA-DEADDROP.md` | 571 | 1 | `5b3a5671ba1ce50d` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `reports/analysis/PYINSTALLER-PAYLOADS.md` | 32 | 1 | `0a7c7b4f5779b81c` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `reports/analysis/PYINSTALLER-PAYLOADS.md` | 34 | 1 | `db64ab63b3512400` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `reports/analysis/PYINSTALLER-PAYLOADS.md` | 58 | 1 | `656a31df55b47cce` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `reports/analysis/PYINSTALLER-PAYLOADS.md` | 130 | 2 | `a52406489e44b3ba` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `scripts/dynamic/gminst_infra_server.py` | 30 | 1 | `a596266ac0c59512` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `scripts/static/update_iocs_stix.py` | 15 | 1 | `a52406489e44b3ba` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `scripts/static/update_iocs_stix.py` | 16 | 1 | `5b3a5671ba1ce50d` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `scripts/static/update_iocs_stix.py` | 17 | 1 | `0a7c7b4f5779b81c` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `tools/de4dot-cex/LICENSES/LICENSE.de4dot.txt` | 20 | 1 | `48b76ef022fb5174` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | direct_payload_url | `tools/de4dot-cex/LICENSES/LICENSE.dnlib.txt` | 24 | 1 | `96522643fdcd5917` | Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido. |
| high | telegram_bot_endpoint | `README.md` | 233 | 1 | `fdb02c290b866274` | Sustituir por endpoint redactado en público; el bot ID forma parte del material de autenticación. |
| high | telegram_bot_endpoint | `detection/iocs/urls.csv` | 5 | 1 | `92862a5620fabbf4` | Sustituir por endpoint redactado en público; el bot ID forma parte del material de autenticación. |
| high | telegram_bot_endpoint | `detection/iocs/urls.csv` | 6 | 1 | `7771f44067b3756b` | Sustituir por endpoint redactado en público; el bot ID forma parte del material de autenticación. |
| high | telegram_bot_endpoint | `detection/stix/stix_bundle.json` | 254 | 1 | `92862a5620fabbf4` | Sustituir por endpoint redactado en público; el bot ID forma parte del material de autenticación. |
| high | telegram_bot_endpoint | `detection/stix/stix_bundle.json` | 270 | 1 | `7771f44067b3756b` | Sustituir por endpoint redactado en público; el bot ID forma parte del material de autenticación. |
| high | telegram_bot_endpoint | `docs/02_BITACORA_FASES_GMINST4LL.md` | 799 | 2 | `fdb02c290b866274` | Sustituir por endpoint redactado en público; el bot ID forma parte del material de autenticación. |
| high | telegram_bot_endpoint | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 217 | 4 | `fdb02c290b866274` | Sustituir por endpoint redactado en público; el bot ID forma parte del material de autenticación. |
| high | telegram_chat_id | `README.md` | 188 | 2 | `4f405c637253fd80` | Redactar el identificador numérico en público; describirlo como chat ID de exfiltración. |
| high | telegram_chat_id | `docs/01_INFORME_PRINCIPAL_GMINST4LL.md` | 157 | 1 | `4f405c637253fd80` | Redactar el identificador numérico en público; describirlo como chat ID de exfiltración. |
| high | telegram_chat_id | `docs/02_BITACORA_FASES_GMINST4LL.md` | 760 | 2 | `4f405c637253fd80` | Redactar el identificador numérico en público; describirlo como chat ID de exfiltración. |
| high | telegram_chat_id | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 250 | 2 | `4f405c637253fd80` | Redactar el identificador numérico en público; describirlo como chat ID de exfiltración. |
| high | telegram_chat_id | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 441 | 2 | `4f405c637253fd80` | Redactar el identificador numérico en público; describirlo como chat ID de exfiltración. |
| high | telegram_chat_id | `docs/05_PENDIENTES_Y_PLAN_GMINST4LL.md` | 97 | 1 | `4f405c637253fd80` | Redactar el identificador numérico en público; describirlo como chat ID de exfiltración. |
| high | telegram_chat_id | `malware_samples/gminst4ll/telegram_analisis.txt` | 14 | 1 | `4f405c637253fd80` | Redactar el identificador numérico en público; describirlo como chat ID de exfiltración. |
| medium | archive_or_barrier_password | `README.md` | 28 | 1 | `e4ac7c04eba2bb01` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `README.md` | 34 | 1 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/01_INFORME_PRINCIPAL_GMINST4LL.md` | 101 | 2 | `de3918690a691d4c` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/02_BITACORA_FASES_GMINST4LL.md` | 250 | 3 | `e4ac7c04eba2bb01` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/02_BITACORA_FASES_GMINST4LL.md` | 523 | 3 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/02_BITACORA_FASES_GMINST4LL.md` | 1265 | 2 | `de3918690a691d4c` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 146 | 1 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 15 | 1 | `e4ac7c04eba2bb01` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 21 | 3 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 270 | 1 | `6041d72dc32c6cde` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/05_PENDIENTES_Y_PLAN_GMINST4LL.md` | 217 | 3 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/05_PENDIENTES_Y_PLAN_GMINST4LL.md` | 490 | 1 | `6dbcc99da8562f7b` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/08_MATRIZ_CAPACIDADES.md` | 10 | 1 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/08_MATRIZ_CAPACIDADES.md` | 35 | 1 | `3b97b8eff0244f74` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/backlog/Backlog_GMinst4ll_Forensics_v2_por_fases.md` | 110 | 1 | `b02bf7ebfd593b0e` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/backlog/Backlog_GMinst4ll_Forensics_v2_por_fases.md` | 131 | 1 | `5dfc86d1089eec7f` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `docs/backlog/Backlog_GMinst4ll_Forensics_v2_por_fases.md` | 373 | 2 | `2daf5a7240150afc` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `malware_samples/gminst4ll/GMinst4ll_analysis.txt` | 2 | 1 | `e4ac7c04eba2bb01` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 67840 | 1 | `2b59a0bd18a94d08` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `malware_samples/gminst4ll/archive_rar_analisis.txt` | 24 | 1 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `malware_samples/systemsp/SystemSP_analysis.txt` | 2 | 1 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `reports/INFORME-FINAL-GMINST4LL.md` | 36 | 1 | `3b97b8eff0244f74` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `reports/analysis/DINAMICO-INFRA-DEADDROP.md` | 497 | 1 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `reports/analysis/DINAMICO-INFRA-DEADDROP.md` | 595 | 1 | `aa33996d60e89311` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `reports/analysis/DINAMICO-INFRA-DEADDROP.md` | 801 | 1 | `3b97b8eff0244f74` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `reports/analysis/EXTRACCION-RAR.md` | 42 | 1 | `0b2c6b193891023c` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `reports/analysis/PYINSTALLER-PAYLOADS.md` | 84 | 1 | `3b97b8eff0244f74` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `reports/analysis/SYSTEMSP-ANALISIS.md` | 7 | 1 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `reports/analysis/TIMELINE-F14-UNIFICADO.md` | 51 | 1 | `3b97b8eff0244f74` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `reports/analysis/TRIAGE-V2-F02F03.md` | 15 | 2 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `reports/analysis/TRIAGE-V2-F02F03.md` | 88 | 1 | `3b97b8eff0244f74` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `scripts/dynamic/vbox_guest.py` | 18 | 1 | `ceb969f320cba2e5` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `scripts/static/triage_enrich.py` | 35 | 1 | `805b23382001a7af` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | archive_or_barrier_password | `scripts/utils/verify_appy_patched_enc.py` | 4 | 1 | `b9776d7ddf459c9a` | Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura. |
| medium | dead_drop_url | `README.md` | 229 | 1 | `afb5eb93f952fd2c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `README.md` | 230 | 1 | `cd05cc0ad4a9e18c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `detection/iocs/urls.csv` | 2 | 1 | `298939ba352dedf0` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `detection/iocs/urls.csv` | 3 | 1 | `3c6f40d6a58c79d5` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `detection/iocs/urls.csv` | 7 | 1 | `2c4b5d8b4d6b1f65` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `detection/iocs/urls.csv` | 9 | 1 | `eb00491520c55751` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `detection/stix/stix_bundle.json` | 206 | 1 | `afb5eb93f952fd2c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `detection/stix/stix_bundle.json` | 222 | 1 | `cd05cc0ad4a9e18c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `detection/stix/stix_bundle.json` | 286 | 1 | `173abe9d76d83110` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `detection/stix/stix_bundle.json` | 680 | 1 | `781f11c433b3a7f0` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/01_INFORME_PRINCIPAL_GMINST4LL.md` | 137 | 2 | `afb5eb93f952fd2c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/01_INFORME_PRINCIPAL_GMINST4LL.md` | 138 | 2 | `cd05cc0ad4a9e18c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/01_INFORME_PRINCIPAL_GMINST4LL.md` | 140 | 2 | `173abe9d76d83110` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/02_BITACORA_FASES_GMINST4LL.md` | 411 | 3 | `afb5eb93f952fd2c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/02_BITACORA_FASES_GMINST4LL.md` | 412 | 2 | `cd05cc0ad4a9e18c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/02_BITACORA_FASES_GMINST4LL.md` | 414 | 2 | `173abe9d76d83110` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 213 | 2 | `afb5eb93f952fd2c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 214 | 2 | `cd05cc0ad4a9e18c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 216 | 2 | `173abe9d76d83110` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 430 | 1 | `afb5eb93f952fd2c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 453 | 1 | `cd05cc0ad4a9e18c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `docs/backlog/V2-ESTADO-INICIAL.md` | 87 | 2 | `781f11c433b3a7f0` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 2062 | 1 | `71110c49a94c8823` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 2221 | 1 | `2184cd3575068f8a` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 2223 | 1 | `afb5eb93f952fd2c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `malware_samples/gminst4ll/ips_dominios_analisis.txt` | 7 | 1 | `cd05cc0ad4a9e18c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `malware_samples/gminst4ll/ips_dominios_analisis.txt` | 8 | 1 | `173abe9d76d83110` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `malware_samples/gminst4ll/ips_dominios_analisis.txt` | 9 | 1 | `afb5eb93f952fd2c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `malware_samples/gminst4ll/p4_reddit_pastebin_analisis.txt` | 9 | 1 | `cd05cc0ad4a9e18c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `malware_samples/gminst4ll/p4_reddit_pastebin_analisis.txt` | 10 | 1 | `173abe9d76d83110` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `malware_samples/gminst4ll/p4_reddit_pastebin_analisis.txt` | 11 | 1 | `afb5eb93f952fd2c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `reports/analysis/DINAMICO-INFRA-DEADDROP.md` | 50 | 1 | `5b31e03fc7b902b1` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `reports/analysis/DINAMICO-INFRA-DEADDROP.md` | 182 | 3 | `781f11c433b3a7f0` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `reports/analysis/DINAMICO-INFRA-DEADDROP.md` | 445 | 1 | `afb5eb93f952fd2c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `reports/analysis/DINAMICO-INFRA-DEADDROP.md` | 635 | 1 | `cd05cc0ad4a9e18c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `reports/analysis/PULSAR-NET.md` | 42 | 1 | `781f11c433b3a7f0` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `reports/analysis/TREZ-DEADDROP-FALLBACK.md` | 16 | 2 | `173abe9d76d83110` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `reports/analysis/TREZ-DEADDROP-FALLBACK.md` | 20 | 2 | `afb5eb93f952fd2c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `reports/analysis/TREZ-E3-GATE-STATIC-20261216.md` | 36 | 1 | `cd05cc0ad4a9e18c` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | dead_drop_url | `scripts/static/update_iocs_stix.py` | 14 | 1 | `781f11c433b3a7f0` | Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación. |
| medium | email_address | `docs/06_METADATOS_ANALISIS_TXT_GMINST4LL.md` | 215 | 1 | `46434cca93b7ebb5` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `docs/06_METADATOS_ANALISIS_TXT_GMINST4LL.md` | 217 | 1 | `1f77a2aff344a20c` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/github_c2/Windows_Compatibility_Agent.exe_strings.txt` | 3948 | 1 | `1f77a2aff344a20c` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/github_c2/kamzat.exe_strings.txt` | 3991 | 1 | `1f77a2aff344a20c` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/github_c2/postevak.exe_strings.txt` | 2828 | 1 | `1f77a2aff344a20c` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 359 | 8 | `46434cca93b7ebb5` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 13587 | 1 | `99e7fa0e8bb3300f` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 37002 | 1 | `66f50dc18af07a14` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 41509 | 1 | `68a18d9b93b0fb6a` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 46819 | 1 | `5f044afc5c4c9059` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 88221 | 1 | `6330d22276ad686f` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 94034 | 1 | `cf6edfd11e9f9ef0` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 101583 | 1 | `f4446cbffa94642b` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 107051 | 1 | `b1c78ea9a1aef5a9` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 111745 | 1 | `763031f2e9b700ee` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 116209 | 1 | `1c6764d68f266021` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 127454 | 1 | `b80c4bd4e88f550f` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 140537 | 1 | `d83e5762197e2ba8` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 165340 | 1 | `e26c5c1a48f472f6` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 166705 | 1 | `3ea0125021f3ebdf` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 170325 | 1 | `87d3c2aa1df7b8a0` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 174116 | 1 | `16c6b3c5106130bd` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 176687 | 1 | `3618fa43c77b8841` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 209034 | 1 | `832b2626bff3a544` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `tools/de4dot-cex/LICENSES/LICENSE.QuickLZ.txt` | 4 | 1 | `7c8307953e6612d5` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `tools/de4dot-cex/LICENSES/LICENSE.de4dot.txt` | 2 | 1 | `efd7b2b7766f8be8` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `tools/de4dot-cex/LICENSES/LICENSE.dnlib.txt` | 2 | 1 | `efd7b2b7766f8be8` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | email_address | `tools/de4dot-cex/LICENSES/LICENSE.lzmat.txt` | 25 | 1 | `200fc1f7dd3e8331` | Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros. |
| medium | personal_or_operator_handle | `README.md` | 188 | 2 | `15c88359e147319c` | Valorar seudónimo/handle como dato personal o de atribución; redactar salvo necesidad defensiva justificada. |
| medium | personal_or_operator_handle | `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` | 712 | 1 | `15c88359e147319c` | Valorar seudónimo/handle como dato personal o de atribución; redactar salvo necesidad defensiva justificada. |
| medium | personal_or_operator_handle | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 162 | 1 | `c575a1a968151f4f` | Valorar seudónimo/handle como dato personal o de atribución; redactar salvo necesidad defensiva justificada. |
| medium | personal_or_operator_handle | `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` | 740 | 2 | `15c88359e147319c` | Valorar seudónimo/handle como dato personal o de atribución; redactar salvo necesidad defensiva justificada. |
| medium | personal_or_operator_handle | `reports/analysis/PYINSTALLER-PAYLOADS.md` | 101 | 1 | `c575a1a968151f4f` | Valorar seudónimo/handle como dato personal o de atribución; redactar salvo necesidad defensiva justificada. |
| medium | personal_or_operator_handle | `reports/analysis/TIMELINE-Y-OSINT.md` | 30 | 1 | `15c88359e147319c` | Valorar seudónimo/handle como dato personal o de atribución; redactar salvo necesidad defensiva justificada. |
| medium | third_party_binary_tool | `tools/de4dot-cex.zip` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/Test.Rename.Dll.dll` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/Test.Rename.exe` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/AssemblyData.dll` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/AssemblyServer-CLR20-x64.exe` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/AssemblyServer-CLR20.exe` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/AssemblyServer-CLR40-x64.exe` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/AssemblyServer-CLR40.exe` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/AssemblyServer-x64.exe` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/AssemblyServer.exe` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/BeaEngine.dll` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/LinqBridge.dll` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/de4dot.blocks.dll` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/de4dot.code.dll` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/de4dot.cui.dll` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/de4dot.mdecrypt.dll` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/bin/dnlib.dll` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/de4dot-x64.exe` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | third_party_binary_tool | `tools/de4dot-cex/de4dot.exe` | — | 1 | `—` | Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos. |
| medium | windows_user_path | `docs/05_PENDIENTES_Y_PLAN_GMINST4LL.md` | 215 | 1 | `8389568e484d2461` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `docs/06_METADATOS_ANALISIS_TXT_GMINST4LL.md` | 209 | 1 | `9baf3a40312f3984` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `docs/backlog/Backlog_GMinst4ll_Forensics_v2_por_fases.md` | 1022 | 1 | `efee614420c57ddd` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `docs/backlog/Backlog_maestro_GMinst4ll_Forensics.md` | 424 | 1 | `efee614420c57ddd` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `docs/backlog/V2-ESTADO-INICIAL.md` | 147 | 1 | `f44ceb062e35dfee` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt` | 2059 | 1115 | `9baf3a40312f3984` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `malware_samples/rust_executables/appy.exe_strings.txt` | 9 | 40 | `9baf3a40312f3984` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `reports/analysis/DINAMICO-INFRA-DEADDROP.md` | 155 | 2 | `f44ceb062e35dfee` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `reports/analysis/PDF-Y-PERFIL.md` | 38 | 1 | `efee614420c57ddd` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `reports/analysis/PDF-Y-PERFIL.md` | 48 | 1 | `64286152a0bd3b95` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `reports/analysis/PYINSTALLER-PAYLOADS.md` | 96 | 1 | `9baf3a40312f3984` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `reports/analysis/SIGMA-SYSMON-VALIDATION.md` | 56 | 2 | `f44ceb062e35dfee` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `reports/analysis/TIMELINE-Y-OSINT.md` | 40 | 1 | `2e8da6abcce0761e` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `reports/analysis/TREZ_COR-RUST.md` | 8 | 1 | `9baf3a40312f3984` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `reports/analysis/sigma-sysmon-validation.json` | 145 | 2 | `f44ceb062e35dfee` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `scripts/dynamic/backup.ps1` | 4 | 2 | `8389568e484d2461` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |
| medium | windows_user_path | `scripts/dynamic/send_patched.ps1` | 3 | 1 | `8389568e484d2461` | Normalizar como C:\Users\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida. |

## Regla de uso

- `critical` y `high` son bloqueantes para una copia pública hasta que exista redacción, exclusión o justificación documentada.
- `medium` exige decisión explícita: IoC defensivo necesario, dato personal/operativo a redactar o falso positivo.
- Los binarios de `malware_samples/` no deben publicarse en un repositorio público general; su custodia pertenece a la versión restringida.
