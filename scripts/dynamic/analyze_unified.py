#!/usr/bin/env python3
"""Analiza la evidencia de la campaña unificada: timeline TREZ en Sysmon."""
import re
import sys
from pathlib import Path

path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("derived/lab/dyn/unified-20261216/unified-sysmon.xml")
txt = path.read_text(encoding="utf-8", errors="ignore")
evs = re.findall(r"<Event\s[^>]*>.*?</Event>", txt, flags=re.S)


def d(e, n):
    m = re.search(r"<Data Name='%s'>(.*?)</Data>" % n, e, re.S)
    return m.group(1) if m else ""


rows = []
for e in sorted(evs, key=lambda x: re.search(r"SystemTime='([^']+)'", x).group(1)):
    eid = re.search(r"<EventID>(\d+)</EventID>", e).group(1)
    ts = re.search(r"SystemTime='([^']+)'", e).group(1)[:19]
    img = d(e, "Image").split("\\")[-1]
    if eid == "22" and "TREZ" in d(e, "Image"):
        rows.append((ts, "EID22-dns", img, d(e, "QueryName"), ""))
    elif eid == "3" and "TREZ" in d(e, "Image"):
        rows.append((ts, "EID3-conn", img, d(e, "DestinationHostname") or "-", d(e, "DestinationIp") + ":" + d(e, "DestinationPort")))
    elif eid == "1" and ("TREZ" in img or img.lower() in ("cmd.exe", "powershell.exe")):
        rows.append((ts, "EID1-proc", img, d(e, "CommandLine")[:70], ""))

print("TREZ timeline:")
for r in rows[:30]:
    print(" ", r)
print("total trez-related events:", len(rows))

n22 = sum(1 for e in evs if "<EventID>22</EventID>" in e)
n3 = sum(1 for e in evs if "<EventID>3</EventID>" in e)
print("eid22:", n22, "eid3:", n3, "total:", len(evs))
for e in evs:
    ts = re.search(r"SystemTime='([^']+)'", e).group(1)[:19]
    if "<EventID>22</EventID>" in e and re.search(r"reddit|pastebin|dropbox|telegram|github", d(e, "QueryName"), re.I):
        print("HIT-DNS", ts, d(e, "QueryName"), "proc:", d(e, "Image").split("\\")[-1])
    if "<EventID>3</EventID>" in e and "TREZ" in d(e, "Image"):
        print("HIT-CONN", ts, d(e, "DestinationIp") + ":" + d(e, "DestinationPort"))
    if "<EventID>1</EventID>" in e and "TREZ" in d(e, "Image"):
        print("EID1-TREZ", ts, d(e, "CommandLine")[:60])
