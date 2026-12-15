#!/usr/bin/env python3
"""Inventario estructurado de firmas dentro del overlay de un PE grande.

No extrae ni ejecuta payloads. Produce offsets, validez de cabeceras, distancias y
muestras hex/ASCII para distinguir contenedor real, padding aleatorio o decoys.
"""
import argparse, json, mmap, os, struct, zlib, math
from pathlib import Path
from collections import Counter

SIGS = {
    'MZ': b'MZ',
    'gzip': b'\x1f\x8b\x08',
    'rar4': b'Rar!\x1a\x07\x00',
    'rar5': b'Rar!\x1a\x07\x01\x00',
    'zip': b'PK\x03\x04',
    'pdf': b'%PDF',
    'png': b'\x89PNG\r\n\x1a\n',
    'sqlite': b'SQLite format 3\x00',
    '7z': b'7z\xbc\xaf\x27\x1c',
}

def entropy(buf):
    if not buf: return 0.0
    c=Counter(buf); n=len(buf)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def find_all(mm, sig, start=0, end=None, limit=10000):
    out=[]; pos=start; end=len(mm) if end is None else end
    while len(out)<limit:
        i=mm.find(sig,pos,end)
        if i<0: break
        out.append(i); pos=i+1
    return out

def pe_info(mm, off):
    try:
        if mm[off:off+2] != b'MZ': return {'valid_pe':False,'reason':'no MZ'}
        if off+0x40 >= len(mm): return {'valid_pe':False,'reason':'truncated dos header'}
        e=struct.unpack_from('<I',mm,off+0x3c)[0]
        if e>0x1000 or off+e+0x18>=len(mm): return {'valid_pe':False,'e_lfanew':e,'reason':'implausible e_lfanew'}
        if mm[off+e:off+e+4] != b'PE\0\0': return {'valid_pe':False,'e_lfanew':e,'reason':'no PE signature'}
        machine, nsec, ts = struct.unpack_from('<HHI',mm,off+e+4)
        return {'valid_pe':True,'e_lfanew':e,'machine':hex(machine),'sections':nsec,'timestamp':ts,
                'reasonable': machine in (0x14c,0x8664) and 0<nsec<32}
    except Exception as ex:
        return {'valid_pe':False,'reason':type(ex).__name__}

def gzip_info(mm, off, maxread=2*1024*1024):
    # Lee una ventana acotada; no asume que el stream termine en el fichero.
    end=min(len(mm),off+maxread)
    data=mm[off:end]
    d=zlib.decompressobj(16+zlib.MAX_WBITS)
    try:
        out=d.decompress(data,1024*1024)
        return {'valid_gzip': bool(out) or bool(d.unused_data), 'decompressed_probe':len(out),
                'consumed_probe': len(data)-len(d.unconsumed_tail)-len(d.unused_data),
                'eof': bool(d.eof)}
    except Exception as ex:
        return {'valid_gzip':False,'error':str(ex)[:120]}

def ascii_snip(mm, off, n=96):
    b=bytes(mm[off:min(len(mm),off+n)])
    return ''.join(chr(x) if 32<=x<127 else '.' for x in b)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('file'); ap.add_argument('--overlay-offset',type=lambda x:int(x,0),required=True)
    ap.add_argument('--out',required=True); ap.add_argument('--max-per-sig',type=int,default=10000)
    a=ap.parse_args()
    path=Path(a.file); res={'file':str(path),'size':path.stat().st_size,'overlay_offset':a.overlay_offset,'signatures':{}}
    with open(path,'rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as mm:
        start=a.overlay_offset
        for name,sig in SIGS.items():
            offs=find_all(mm,sig,start,limit=a.max_per_sig)
            items=[]
            for off in offs:
                it={'offset':off,'overlay_relative':off-start,'hex':bytes(mm[off:off+32]).hex(),'ascii':ascii_snip(mm,off)}
                if name=='MZ': it.update(pe_info(mm,off))
                if name=='gzip': it.update(gzip_info(mm,off))
                items.append(it)
            rel=[x['overlay_relative'] for x in items]
            gaps=[rel[i+1]-rel[i] for i in range(len(rel)-1)]
            res['signatures'][name]={'count':len(items),'items':items,'gap_stats':{
                'min':min(gaps) if gaps else None,'max':max(gaps) if gaps else None,
                'unique_small_gaps':sorted(set(g for g in gaps if g<4096))[:100]}}
        # Perfil de entropía por megabyte para distinguir padding uniforme vs regiones estructuradas.
        ent=[]; step=1024*1024
        for pos in range(start,len(mm),step):
            buf=mm[pos:min(len(mm),pos+step)]
            ent.append({'offset':pos,'rel':pos-start,'entropy':round(entropy(buf),3),
                        'zero_ratio':round(buf.count(0)/max(1,len(buf)),4)})
        res['entropy_mb']=ent
        zs=[x for x in ent if x['entropy']<1.0 and x['zero_ratio']>0.9]
        hi=[x for x in ent if x['entropy']>7.8]
        res['entropy_summary']={'mb_blocks':len(ent),'near_zero_blocks':len(zs),'high_entropy_blocks':len(hi),
                                'first_near_zero':zs[:10],'first_high_entropy':hi[:10]}
    out=Path(a.out); out.parent.mkdir(parents=True,exist_ok=True); out.write_text(json.dumps(res,indent=2),encoding='utf-8')
    print(json.dumps({k:res['signatures'][k]['count'] for k in res['signatures']},indent=2))
    print('entropy',res['entropy_summary'])
    print('wrote',out)

if __name__=='__main__': main()
