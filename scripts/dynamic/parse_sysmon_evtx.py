#!/usr/bin/env python3
"""Extrae eventos Sysmon relevantes de un EVTX a JSONL/texto resumen."""
import argparse, json, re
import xml.etree.ElementTree as ET
from Evtx.Evtx import Evtx

NS='{http://schemas.microsoft.com/win/2004/08/events/event}'

def parse_record(xml):
    root=ET.fromstring(xml)
    sys=root.find(NS+'System')
    if sys is None: return None
    eid=(sys.findtext(NS+'EventID') or '')
    ts=''
    time_el=sys.find(NS+'TimeCreated')
    if time_el is not None: ts=time_el.attrib.get('SystemTime','')
    data={}
    ed=root.find(NS+'EventData')
    if ed is not None:
        for d in ed.findall(NS+'Data'):
            data[d.attrib.get('Name','')]=d.text or ''
    return eid,ts,data

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('evtx')
    ap.add_argument('out_jsonl')
    ap.add_argument('out_summary')
    ap.add_argument('--pattern',default=r'TREZ|archive\.rar|TXT1|TXT2|SystemSP|UnRAR|wscript|cmd\.exe|timeout\.exe|pastebin|reddit|telegram|dropbox|VCRUNTIME|seksys7netsy|discord|leveldb|\.ldb|\.log')
    args=ap.parse_args()
    rx=re.compile(args.pattern,re.I)
    counts={}
    hits=[]
    total=0
    with Evtx(args.evtx) as log:
        for rec in log.records():
            total+=1
            xml=rec.xml()
            m=re.search(r'<EventID(?:\s[^>]*)?>(\d+)</EventID>', xml)
            if not m: continue
            eid=m.group(1)
            counts[eid]=counts.get(eid,0)+1
            if eid in {'1','2','3','5','7','8','10','11','12','13','14','15','22','23','26'} and rx.search(xml):
                parsed=parse_record(xml)
                if not parsed: continue
                _eid,ts,data=parsed
                keep={k:v for k,v in data.items() if v and k in {
                    'UtcTime','ProcessGuid','ProcessId','Image','CommandLine','CurrentDirectory','User','ParentImage','ParentCommandLine','ParentProcessId','Hashes',
                    'SourceImage','SourceProcessId','TargetImage','TargetProcessId','TargetFilename','CreationUtcTime','EventType','TargetObject','Details',
                    'DestinationHostname','DestinationIp','DestinationPort','Protocol','Initiated','QueryName','QueryStatus','QueryResults','ImageLoaded','GrantedAccess','CallTrace'
                }}
                hits.append({'record':rec.record_num(),'event_id':int(eid),'time':ts,'data':keep})
    with open(args.out_jsonl,'w',encoding='utf-8') as f:
        for h in hits:
            f.write(json.dumps(h,ensure_ascii=False,sort_keys=True)+'\n')
    with open(args.out_summary,'w',encoding='utf-8') as f:
        f.write(f'total_records={total}\n')
        f.write('event_counts\n')
        for k in sorted(counts,key=lambda x:int(x) if str(x).isdigit() else 999):
            f.write(f'  {k}: {counts[k]}\n')
        f.write(f'relevant_hits={len(hits)}\n\n')
        for h in hits:
            d=h['data']
            parts=[]
            for key in ['Image','CommandLine','TargetFilename','TargetObject','Details','QueryName','DestinationHostname','DestinationIp','DestinationPort','ParentImage','SourceImage','TargetImage']:
                if key in d: parts.append(f'{key}={d[key]}')
            f.write(f"EID{h['event_id']} {h['time']} rec={h['record']} " + ' | '.join(parts) + '\n')
    print(f'total={total} hits={len(hits)} out={args.out_jsonl}')

if __name__=='__main__': main()
