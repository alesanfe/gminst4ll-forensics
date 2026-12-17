"""Convert VirtualBox ELF64 core dump to flat raw memory image for Volatility3."""
import struct, sys, os

def convert(src, dst):
    f = open(src, 'rb')
    assert f.read(4) == b'\x7fELF', 'not ELF'
    f.seek(0x20); phoff = struct.unpack('<Q', f.read(8))[0]
    f.seek(0x36); phentsize = struct.unpack('<H', f.read(2))[0]
    f.seek(0x38); phnum = struct.unpack('<H', f.read(2))[0]
    segs = []
    for i in range(phnum):
        f.seek(phoff + i * phentsize)
        p_type, p_flags = struct.unpack('<II', f.read(8))
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack('<QQQQQQ', f.read(48))
        if p_type == 1 and p_filesz:
            segs.append((p_offset, p_paddr, p_filesz))
    segs.sort(key=lambda s: s[1])
    print(f'{len(segs)} LOAD segments')
    maxend = max(s[1] + s[2] for s in segs)
    print(f'physical range: 0 - {maxend:#x} ({maxend/2**30:.2f} GiB)')
    out = open(dst, 'wb')
    for idx, (off, vaddr, size) in enumerate(segs):  # vaddr is really paddr
        f.seek(off)
        out.seek(vaddr)
        remaining = size
        while remaining:
            chunk = f.read(min(remaining, 16 * 1024 * 1024))
            if not chunk: break
            out.write(chunk)
            remaining -= len(chunk)
        print(f'seg{idx}: vaddr={vaddr:#x} size={size/2**20:.0f} MiB ok')
    out.close(); f.close()
    print('done', os.path.getsize(dst))

if __name__ == '__main__':
    convert(sys.argv[1], sys.argv[2])
