from collections import Counter
import math
from pathlib import Path
import re
import uuid
import json
import pefile
from common import read, digest, report, row, now
from binaries import inspect, decode
from detect import load_log


def scan(path):
    data=read(path)
    meta=inspect(path)
    if digest(data)!=meta['sha256']:
        raise ValueError('File changed during scan')
    size=max(256,math.ceil(len(data)/256))
    entropy=[]
    for i in range(0,len(data),size):
        block=data[i:i+size]
        entropy.append(round(-sum((n/len(block))*math.log2(n/len(block)) for n in Counter(block).values()),4))
    with pefile.PE(data=data,fast_load=True) as pe:
        pe.parse_data_directories(directories=[1,13,2])
        headers={h.name:{k:v['Value'] for k,v in h.dump_dict().items() if isinstance(v,dict) and isinstance(v['Value'],int)}
                 for h in (pe.DOS_HEADER,pe.FILE_HEADER,pe.OPTIONAL_HEADER)}
        headers['Directories']={x.name:[hex(x.VirtualAddress),x.Size] for x in pe.OPTIONAL_HEADER.DATA_DIRECTORY}
        deps=[dict(library=decode(d.dll),type=kind,symbols=[decode(x.name) or '#'+str(x.ordinal) for x in d.imports])
              for kind in ('DIRECTORY_ENTRY_IMPORT','DIRECTORY_ENTRY_DELAY_IMPORT') for d in getattr(pe,kind,[])]
        versions={}
        for group in getattr(pe,'FileInfo',[]):
            for item in group:
                for table in getattr(item,'StringTable',[]):
                    versions.update({decode(k):decode(v) for k,v in table.entries.items()})
    rows=[row('Section',s['name'],s['rva'],s) for s in meta['sections']]
    rows.extend(row('Import',d['library'],str(len(d['symbols']))+' symbols',d) for d in deps)
    rows.extend(row('Export',e['name'],e['rva'],e) for e in meta['exports'])
    from lab import enrich
    return enrich(path,report('Inspector',meta['name'],f"{len(data):,} bytes · AMD64 · {meta['authenticode']['status']}",rows,
                  **meta,headers=headers,dependencies=deps,versions=versions,entropy=entropy,block=size),data)


def page(path,sha,mode,offset,query=''):
    data=read(path)
    if digest(data)!=sha: raise ValueError('Select the original file with matching SHA-256')
    if not 0<=offset<len(data):raise ValueError('File offset out of range')
    if mode=='hex':
        return dict(offset=offset,hex=data[offset:offset+1024].hex(),size=len(data))
    hits=[]
    for encoding,pattern in [('ascii',rb'[\x20-\x7e]{5,512}'),('utf-16-le',rb'(?:[\x20-\x7e]\x00|[\x01\x10-\x4f\x51]\x04){5,512}')]:
        count=0
        for match in re.compile(pattern).finditer(data,offset):
            text=match.group().decode(encoding)
            if query.casefold() in text.casefold():
                hits.append(dict(offset=match.start(),text=text,encoding=encoding))
                count+=1
                if count>=251:break
    hits.sort(key=lambda h:h['offset'])
    return dict(items=hits[:250],next=hits[250]['offset'] if len(hits)>250 else None)


def sbom(doc,dest):
    m=doc['evidence']
    names=m['imports']
    root={'type':'file','name':m['name'],'bom-ref':m['sha256'],'hashes':[{'alg':'SHA-256','content':m['sha256']}]}
    bom=dict(bomFormat='CycloneDX',specVersion='1.5',version=1,serialNumber='urn:uuid:'+str(uuid.uuid4()),
             metadata=dict(timestamp=now(),component=root),
             components=[{'type':'library','name':n,'bom-ref':'import:'+n} for n in names],
             dependencies=[{'ref':m['sha256'],'dependsOn':['import:'+n for n in names]}])
    dest.mkdir(exist_ok=True,parents=True)
    path=dest/(uuid.uuid4().hex+'.cdx.json')
    path.write_text(json.dumps(bom,indent=2),encoding='utf-8')
    return dict(file=str(path))


def timeline(path):
    events,sha=load_log(path,True)
    events.sort(key=lambda e:(e.get('utc') or 'z',int(e['record_id']) if str(e['record_id']).isdigit() else 0))
    labels={1:'Start',5:'Exit',7:'Load'}
    rows=[row(labels[e['event_id']],e['module'] or e['application'],e['utc'] or 'Unknown time',e) for e in events]
    return report('Timeline',Path(path).name,f'{len(events)} Sysmon events',rows,sha256=sha,source='Event IDs 1, 5, 7')


def compare_runs(left,right):
    def counts(doc):
        result=Counter()
        for r in doc['rows']:
            e=r['detail']
            result[(e.get('application',''),e.get('module',''),e.get('sha256') or '?',e.get('event_id',7))]+=1
        return result
    a,b=counts(left),counts(right)
    rows=[row('Added' if not a[k] else 'Removed' if not b[k] else 'Changed',k[1] or k[0],
              f'{a[k]} → {b[k]}',dict(application=k[0],module=k[1],sha256=k[2],event_id=k[3],before=a[k],after=b[k]))
          for k in sorted(a.keys()|b.keys()) if a[k]!=b[k]]
    return report('Behavior diff',left['title']+' → '+right['title'],f'{len(rows)} changed counts by process, event type, module and digest',rows,
                  links=[left['id'],right['id']])
