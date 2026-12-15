#!/usr/bin/env python3
"""Utilidades reproducibles para el reversing estático dirigido de TREZ.

Solo análisis estático defensivo: no ejecuta la muestra. Parsea PE/.pdata,
localiza xrefs RIP-relative a cadenas relevantes y desensambla funciones con
anotaciones de strings/tablas.
"""

import argparse
import bisect
import pickle
import struct
from pathlib import Path

import numpy as np
import pefile
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

DEFAULT_SAMPLE = Path("derived/triage/samples/TREZ_cor 4.52.3.exe")

INTERESTING_STRINGS = {
    0x14093F2B0: "batch_text",
    0x1409401E0: "batch_fmt_table",
    0x14093F28B: "programdata",
    0x140940228: "TXT2",
    0x14094022C: "TXT1",
    0x140940230: "archive.rar",
    0x14094023B: ".vbs",
    0x1409402D0: "vbs_prefix",
    0x140940324: "vbs_suffix",
    0x140940348: "vbs_fmt_table",
    0x140940278: "wscript",
    0x14094027F: "//B",
    0x140940282: "unknown",
    0x140940289: "default.bat",
    0x140940294: ".bat",
    0x140940388: "dropbox_url",
    0x140940418: "dl0",
    0x14094041C: "dl1",
    0x140940438: "avgsvc",
    0x140940478: "avgnt",
    0x14094047F: "cmd/C",
    0x140940484: "tasklist",
    0x1409404D8: "system_exception",
    0x1409404E9: "fault_text",
}


class TrezPE:
    def __init__(self, path: Path):
        self.path = path
        self.pe = pefile.PE(str(path), fast_load=True)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.text = next(s for s in self.pe.sections if s.Name.startswith(b".text"))
        self.pdata = next(s for s in self.pe.sections if s.Name.startswith(b".pdata"))
        self.functions = self._parse_pdata()
        self.starts = [f[0] for f in self.functions]
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True

    def _parse_pdata(self):
        raw = self.pe.__data__[self.pdata.PointerToRawData:self.pdata.PointerToRawData + self.pdata.SizeOfRawData]
        out = []
        for pos in range(0, len(raw) - 12, 12):
            begin, end, _unwind = struct.unpack("<III", raw[pos:pos + 12])
            if begin and end and begin < end:
                out.append((self.base + begin, self.base + end))
        return out

    def function_containing(self, va: int):
        idx = bisect.bisect_right(self.starts, va) - 1
        if idx >= 0 and self.functions[idx][0] <= va < self.functions[idx][1]:
            return self.functions[idx]
        return None

    def read_va(self, va: int, size: int) -> bytes:
        try:
            return self.pe.get_data(va - self.base, size)
        except Exception:
            return b""

    def ascii_at(self, va: int, maximum: int = 120) -> str:
        data = self.read_va(va, maximum)
        chars = []
        for byte in data:
            if byte in (9, 10, 13) or 32 <= byte < 127:
                chars.append(chr(byte))
            else:
                break
        return "".join(chars)

    def text_file_offset(self, va: int) -> int:
        return va - self.base - self.text.VirtualAddress + self.text.PointerToRawData

    def scan_rip_xrefs(self, targets=None):
        targets = dict(targets or INTERESTING_STRINGS)
        raw = self.text.PointerToRawData
        va0 = self.base + self.text.VirtualAddress
        blob = self.pe.__data__[raw:raw + self.text.SizeOfRawData]
        keys = np.array(list(targets.keys()), dtype=np.uint64)
        hits = {key: [] for key in targets}
        for shift in range(4):
            usable = (len(blob) - shift) // 4 * 4
            if usable <= 0:
                continue
            words = np.frombuffer(blob[shift:shift + usable], dtype=np.uint32).astype(np.int32).astype(np.int64)
            positions = np.arange(len(words), dtype=np.int64) * 4 + shift
            target = (va0 + positions + 4 + words).astype(np.uint64)
            mask = np.isin(target, keys)
            for idx in np.nonzero(mask)[0]:
                hits[int(target[idx])].append(int(va0 + positions[idx]))
        return {targets[key]: (key, value) for key, value in hits.items()}

    def annotate_mem(self, va: int) -> str:
        parts = []
        text = self.ascii_at(va)
        if len(text) >= 3:
            parts.append(f"ascii={text[:100]!r}")
        raw = self.read_va(va, 16)
        if len(raw) >= 16:
            qwords = struct.unpack("<QQ", raw)
            if any(0x140000000 <= value < 0x141000000 for value in qwords):
                parts.append("qwords=[" + ",".join(hex(value) for value in qwords) + "]")
        return " ".join(parts)

    def disassemble_function(self, start: int, end: int):
        offset = self.text_file_offset(start)
        code = self.pe.__data__[offset:offset + end - start]
        lines = [f"### FUNCTION {start:#x}-{end:#x} size={end - start}"]
        for ins in self.md.disasm(code, start):
            extra = ""
            if ins.mnemonic.startswith("call") and ins.operands and ins.operands[0].type == X86_OP_IMM:
                target = ins.operands[0].imm
                function = self.function_containing(target)
                extra = f" ; call {target:#x}"
                if function:
                    extra += f" (fn {function[0]:#x}+{target - function[0]:#x})"
            elif ins.mnemonic.startswith("j") and ins.operands and ins.operands[0].type == X86_OP_IMM:
                extra = f" ; -> {ins.operands[0].imm:#x}"
            elif ins.operands:
                for op in ins.operands:
                    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                        target = ins.address + ins.size + op.mem.disp
                        extra = f" ; rip->{target:#x}" + self.annotate_mem(target)
                        break
            lines.append(f"{ins.address:016x}  {ins.mnemonic:8s} {ins.op_str:42s}{extra}")
        return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("sample", nargs="?", type=Path, default=DEFAULT_SAMPLE)
    parser.add_argument("--xref-out", type=Path)
    parser.add_argument("--disasm-out", type=Path)
    parser.add_argument("--function", type=lambda x: int(x, 0), action="append", default=[])
    args = parser.parse_args()

    trez = TrezPE(args.sample)
    if args.xref_out:
        xrefs = trez.scan_rip_xrefs()
        args.xref_out.parent.mkdir(parents=True, exist_ok=True)
        args.xref_out.write_bytes(pickle.dumps(xrefs))
        for name, (target, hits) in xrefs.items():
            print(f"{name} {target:#x}: " + ",".join(hex(hit) for hit in hits))

    if args.disasm_out:
        selected = args.function or [
            0x140004D30, 0x140005A40, 0x140005F60, 0x140006B90,
            0x140007E10, 0x140008740, 0x140008980, 0x140009130,
            0x14000D720, 0x14001AE00, 0x1400164F0, 0x14002E240,
        ]
        done = set()
        output = []
        for va in selected:
            function = trez.function_containing(va)
            if function and function not in done:
                output.append(trez.disassemble_function(*function))
                done.add(function)
        args.disasm_out.parent.mkdir(parents=True, exist_ok=True)
        args.disasm_out.write_text("\n".join(output), encoding="utf-8")
        print(f"wrote {args.disasm_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
