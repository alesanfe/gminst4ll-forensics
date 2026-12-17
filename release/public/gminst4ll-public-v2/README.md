# GMinst4ll Forensics — versión pública sanitizada

Esta copia es una **versión pública de máxima seguridad** generada desde el expediente restringido.

## Qué se ha eliminado o transformado

- No incluye muestras de malware, contenedores, binarios de terceros, historial Git ni evidencia dinámica pesada.
- Tokens, chat IDs, handles, correos, rutas de usuario, contraseñas y credenciales de laboratorio están redactados.
- URLs e infraestructura histórica aparecen defangadas (`hxxps://`) y los parámetros de acceso en enlaces están redactados.
- Los IoCs de red exactos quedan degradados deliberadamente. Los hashes y artefactos de host permanecen como indicadores principales.

## Uso previsto

Leer primero `reports/publication/00-RESUMEN-EJECUTIVO.md` y después `reports/publication/01-INFORME-PRINCIPAL.md`. Las reglas YARA/Sigma/Suricata incluidas son una referencia defensiva sanitizada; antes de uso operativo, revisar `reports/publication/08-ANEXO-DETECCIONES.md` y validar contra telemetría propia.

La versión restringida con evidencia primaria y valores exactos permanece fuera de esta copia, bajo control de acceso.
