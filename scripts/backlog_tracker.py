#!/usr/bin/env python3
"""Tracker del backlog maestro GMinst4ll.

Parsea docs/backlog/Backlog_maestro_GMinst4ll_Forensics.md, mantiene
docs/backlog/tracker.json y regenera docs/backlog/TRACKER.md.

Uso:
  python scripts/backlog_tracker.py init
  python scripts/backlog_tracker.py set P0-001 DONE --artifact ruta --notes "nota"
  python scripts/backlog_tracker.py render
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKLOG = ROOT / "docs/backlog/Backlog_maestro_GMinst4ll_Forensics.md"
TJSON = ROOT / "docs/backlog/tracker.json"
TMD = ROOT / "docs/backlog/TRACKER.md"

TASK_RE = re.compile(r"^- \[.\] \*\*(P\d-\d+)\s*—\s*([^*]+)\*\*", re.M)
VALID = {"PENDIENTE", "EN_CURSO", "DONE", "DIFERIDO", "BLOQUEADO", "NO_APLICA", "PARCIAL"}


def parse_backlog():
    text = BACKLOG.read_text(encoding="utf-8")
    tasks = {}
    for m in TASK_RE.finditer(text):
        tid, title = m.group(1), m.group(2).strip().rstrip(".")
        tasks[tid] = title
    return tasks


def load():
    if TJSON.exists():
        return json.loads(TJSON.read_text(encoding="utf-8"))
    return {}


def save(data):
    TJSON.write_text(json.dumps(data, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8")


def render(data):
    tasks = parse_backlog()
    lines = ["# TRACKER — Backlog maestro GMinst4ll Forensics", "",
             "Generado por `scripts/backlog_tracker.py`. No editar a mano.", "",
             "| Tarea | Estado | Artefacto de aceptación | Notas |", "|---|---|---|---|"]
    counts = {}
    for tid in sorted(tasks, key=lambda t: (t.split("-")[0], int(t.split("-")[1]))):
        entry = data.get(tid, {})
        st = entry.get("status", "PENDIENTE")
        counts[st] = counts.get(st, 0) + 1
        art = entry.get("artifact", "")
        notes = entry.get("notes", "").replace("|", "\\|")
        lines.append(f"| {tid} | {st} | {art} | {notes} |")
    lines += ["", "## Resumen", ""]
    for st, n in sorted(counts.items()):
        lines.append(f"- {st}: {n}")
    lines.append(f"- TOTAL: {sum(counts.values())}")
    TMD.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "render"
    data = load()
    if cmd == "init":
        for tid in parse_backlog():
            data.setdefault(tid, {"status": "PENDIENTE", "artifact": "", "notes": ""})
        save(data)
        render(data)
        print(f"init: {len(data)} tareas")
    elif cmd == "set":
        tid, st = sys.argv[2], sys.argv[3]
        assert st in VALID, f"estado invalido {st}"
        art = notes = ""
        if "--artifact" in sys.argv:
            art = sys.argv[sys.argv.index("--artifact") + 1]
        if "--notes" in sys.argv:
            notes = sys.argv[sys.argv.index("--notes") + 1]
        e = data.setdefault(tid, {})
        e["status"] = st
        if art:
            e["artifact"] = art
        if notes:
            e["notes"] = notes
        save(data)
        render(data)
        print(f"{tid} -> {st}")
    elif cmd == "render":
        render(data)
        print("render ok")
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
