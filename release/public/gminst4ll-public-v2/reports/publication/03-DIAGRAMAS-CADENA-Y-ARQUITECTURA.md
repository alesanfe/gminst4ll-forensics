# Diagramas — cadena de infección y arquitectura por componentes

**Estado:** versión editorial consolidada  
**Lectura:** las aristas indican relación técnica documentada; cuando la evidencia es inferida o limitada se marca explícitamente.

## 1. Cadena de infección reconstruida

```mermaid
flowchart TD
    A[Distribución pública<br/>señuelo instalador/minero] --> B[GMinst4ll 2.03.rar<br/>contenedor inicial]
    B --> C[TREZ_cor 4.52.3.exe<br/>Rust stage-1]

    C --> D[Robo/preparación de secretos<br/>Discord + navegadores Chromium]
    C --> E[Dead-drop resolver<br/>Reddit/Pastebin]
    E --> F[Configuración dinámica<br/>token/chat + URL de payload]
    C --> G[Scan AV<br/>tasklist]
    C --> H[Telegram sendDocument<br/>implementado, no observado]
    F --> I[Descarga SystemSP.rar<br/>validada en laboratorio simulado]
    I --> J[SystemSP.rar]
    J --> K[max.vbs<br/>persistencia/exclusiones]
    J --> L[babuchen.bat<br/>sabotaje defensas/RunOnceEx]
    J --> M[rodendron.vbs<br/>descarga posterior GitHub]
    J --> N[WinStatChecking.bat<br/>hosts/DNS]

    M --> O[Windows_Compatibility_Agent.exe<br/>o equivalente kamzat]
    P[kamzat.exe] -. mismo max.pyc .-> O
    Q[postevak.exe] --> R[Reinstala kamzat como<br/>%TEMP% RuntimeBroker.exe]
    O --> S[start.zip<br/>contenido original ausente]
    O --> T[appy.exe]
    R --> O
    T --> U[Pulsar RAT .NET]
    U --> V[Keylogger / HVNC / shell<br/>webcam / audio / archivos / registry]
    U --> W[Clipper cripto<br/>BTC validado en laboratorio]
    U --> X[C2 TLS + protobuf-net]
    Y[WCA-Host.exe] --> Z[Reinstalación + limpieza<br/>anti-forense/anti-monitor]
    Z --> O

    classDef confirmed fill:#1b5e20,color:#fff;
    classDef implemented fill:#f9a825,color:#111;
    classDef limited fill:#ef6c00,color:#fff;
    class A,B,C,D,E,F,I,J,K,L,M,N,O,P,Q,R,T,U,X,Y,Z confirmed;
    class G,V implemented;
    class H,S,W limited;
```

**Notas de interpretación**

- Telegram está implementado pero no se observó como evento de exfiltración.
- `start.zip` original no está disponible; no se infiere contenido exacto.
- El staging TREZ→SystemSP fue validado con infraestructura simulada y payloads/variantes controladas.
- Los efectos destructivos de SystemSP están confirmados en código, pero se neutralizaron en laboratorio.
- El clipper BTC de Pulsar sí fue validado dinámicamente; otras monedas quedan como capacidad de código/configuración no observada.

## 2. Arquitectura por componentes

```mermaid
flowchart LR
    subgraph Distribución
        EXT[Enlaces públicos y señuelos]
        OSINT[Plataformas archivadas<br/>YouTube/MediaFire/Tumblr/Discord]
    end

    subgraph Stage1[TREZ_cor / GMinst4ll — Rust]
        TGUI[GUI señuelo]
        TSTEAL[Stealer Chromium/Discord]
        TDD[Dead-drop resolver]
        TTG[Cliente Telegram implementado]
        TSCAN[Scan AV tasklist]
        TSTAGE[Staging SystemSP]
    end

    subgraph Stage2[SystemSP — scripts]
        SMAX[max.vbs]
        SBAB[babuchen.bat]
        SROD[rodendron.vbs]
        SWIN[WinStatChecking.bat]
    end

    subgraph Stage3[Payloads Python y mantenimiento]
        KAM[kamzat.exe]
        WCA[Windows_Compatibility_Agent.exe]
        POST[postevak.exe]
        WCAH[WCA-Host.exe]
    end

    subgraph Stage4[Loader y RAT]
        APPY[appy.exe loader]
        PUL[Pulsar RAT .NET]
        C2[C2 TLS/protobuf-net]
    end

    EXT --> TGUI
    OSINT -. evidencia de campaña .-> EXT
    TGUI --> TSTEAL
    TSTEAL --> TTG
    TDD --> TSTAGE
    TSCAN --> TSTAGE
    TSTAGE --> SMAX
    SMAX --> SBAB
    SBAB --> SROD
    SROD --> SWIN
    SROD --> WCA
    KAM -. mismo build lógico .-> WCA
    POST --> KAM
    WCAH --> WCA
    WCA --> APPY
    KAM --> APPY
    APPY --> PUL
    PUL --> C2
```

## 3. Aristas y nivel de evidencia

| Arista | Evidencia principal | Estado |
|---|---|---|
| GMinst4ll → TREZ_cor | extracción RAR verificada e inventario | confirmado |
| TREZ → Reddit/Pastebin | reversing + infra/PCAP/Sysmon de laboratorio | confirmado |
| TREZ → Telegram | reversing/endpoint implementado | implementado, no observado |
| TREZ → SystemSP.rar | infra simulada + artefactos + variante instrumentada | confirmado con limitaciones |
| SystemSP → persistencia/sabotaje | scripts extraídos | intento confirmado en código |
| rodendron → GitHub/WCA | URL y lógica en script | confirmado en código |
| kamzat ↔ WCA | mismo `max.pyc`, ssdeep 99, TLSH diff 15 | confirmado |
| postevak → kamzat/RuntimeBroker | payload final desempaquetado | confirmado estáticamente |
| kamzat/WCA → appy/Pulsar | lógica `max.pyc` y telemetría de laboratorio | confirmado con ausencia de start.zip original |
| Pulsar → clipper BTC | protobuf-net subtypes + validación portapapeles | observado en laboratorio |
| Pulsar → HVNC/webcam/shell | clases/librerías decompiladas | implementado, no ejercitado |

## 4. Puntos donde la evidencia es inferida o limitada

1. **Orden exacto operativo fuera de laboratorio:** inferido por código y OSINT; no hay endpoint real.
2. **Contenido de `start.zip`:** ausente; no se inventa.
3. **Efectos destructivos de SystemSP:** código confirmado; efectos reales no observados por neutralización.
4. **Atribución a persona real:** no demostrada; solo hipótesis de confianza media.
5. **Ciclo de vida actual de URLs:** infraestructura histórica/volátil; no usar como bloqueo vigente sin verificación externa.

## 5. Fuentes técnicas

- `reports/analysis/DINAMICO-INFRA-DEADDROP.md`
- `reports/analysis/TIMELINE-F14-UNIFICADO.md`
- `reports/analysis/PYINSTALLER-PAYLOADS.md`
- `reports/analysis/PULSAR-NET.md`
- `reports/analysis/SYSTEMSP-ANALISIS.md`
- `reports/analysis/TREZ-DEADDROP-FALLBACK.md`
- `reports/analysis/TREZ-E3-GATE-STATIC-20261216.md`
