import csv, json, os, re, uuid, subprocess, tempfile
from datetime import datetime, timezone
from pathlib import Path
from statistics import median
import xml.etree.ElementTree as ET
import pefile
from common import ROOT, powershell, row, report, read, digest

def enrich(path,doc,data):
    meta=doc['evidence']
    with pefile.PE(data=data,fast_load=True) as pe:
        pe.parse_data_directories(directories=[6])
        linker=f'{pe.OPTIONAL_HEADER.MajorLinkerVersion}.{pe.OPTIONAL_HEADER.MinorLinkerVersion}'
        meta['linker_version']=linker
        meta['pe_timestamp']=pe.FILE_HEADER.TimeDateStamp
        meta['image_size']=pe.OPTIONAL_HEADER.SizeOfImage
        meta['pdb']=[]
        for entry in getattr(pe,'DIRECTORY_ENTRY_DEBUG',[]):
            p=entry.struct.PointerToRawData
            buf=data[p:p+min(4096,entry.struct.SizeOfData)]
            if buf.startswith(b'RSDS') and len(buf)>24:
                meta['pdb'].append(dict(guid=str(uuid.UUID(bytes_le=buf[4:20])),age=int.from_bytes(buf[20:24],'little'),
                    name=Path(buf[24:].split(b'\0')[0].decode('utf8','replace')).name))
        hints=[]
        if b'Rich' in data[:pe.DOS_HEADER.e_lfanew]:hints.append('Rich header marker')
        if any('libgcc' in n or 'libstdc++' in n for n in meta['imports']):hints.append('GNU runtime imports')
        if any('vcruntime' in n or 'msvcp' in n for n in meta['imports']):hints.append('Microsoft runtime imports')
        if meta['pdb']:hints.append('CodeView RSDS')
        if b'clang version ' in data:hints.append('Clang version string')
        meta['toolchain']=dict(linker=linker,signals=hints,compiler='Unknown · indicators only')
        provenance=ROOT/'build/toolchains.json'
        if provenance.exists():
            meta['toolchain'].update(json.loads(provenance.read_text('utf8')).get(meta['sha256'],{}))
        meta['rtti']=[]
        for s in pe.sections:
            if s.Name.rstrip(b'\0') not in (b'.data',b'.rdata'):continue
            for m in re.finditer(rb'\.\?A[UV][A-Za-z0-9_?$@]{1,250}@@\x00',s.get_data()):
                meta['rtti'].append(dict(type=m[0][:-1].decode(),file_offset=hex(s.PointerToRawData+m.start()),section=s.Name.rstrip(b'\0').decode()))
                if len(meta['rtti'])>=2048:break
            if len(meta['rtti'])>=2048:break
    for d in meta['rtti']:doc['rows'].append(row('RTTI',d['type'],'MSVC type name candidate',d))
    return doc

def similarity(a,b):
    if any(d['kind']!='Inspector' for d in (a,b)):raise ValueError('Two PE inspections required')
    rows=[]
    for field in ('imports','exports','sections','rtti','section hashes'):
        def tokens(doc):
            x=doc['evidence']
            if field=='imports':return set(x['imports'])
            if field=='section hashes':return {i['sha256'] for i in x['sections']}
            return {i['type' if field=='rtti' else 'name'] for i in x.get(field,[])}
        x,y=tokens(a),tokens(b)
        if x|y:
            score=len(x&y)/len(x|y)
            rows.append(row('Jaccard',field,f'{score:.1%}',dict(common=len(x&y),union=len(x|y),score=score,added=sorted(y-x)[:100],removed=sorted(x-y)[:100])))
    return report('Similarity',a['title']+' / '+b['title'],'Structural overlap by feature set',rows,links=[a['id'],b['id']])

def eventlog(path):
    path=Path(path)
    if path.suffix.lower()=='.etl':
        if path.stat().st_size>64*1024**2:raise ValueError('ETL limit 64 MiB')
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as folder:
            out=Path(folder)/'events.xml'
            tool=Path(os.environ['SystemRoot'])/'System32/tracerpt.exe'
            subprocess.run([str(tool),str(path.resolve()),'-o',str(out),'-of','XML','-lr'],cwd=folder,
                           timeout=70,check=True,capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW)
            data=read(out,24*1024**2)
    elif path.suffix.lower()=='.evtx':
        data=powershell(r"""$n=0
'<Events>'
Get-WinEvent -Path ([Management.Automation.WildcardPattern]::Escape($env:TG_INPUT)) -Oldest -MaxEvents 5001 -ErrorAction Stop | ForEach-Object {
  $s=$_.ToXml()
  $n+=$s.Length
  if ($n -gt 12000000) {throw 'Reduce interval'}
  $s
}
'</Events>'""",path)
    else:data=read(path,24*1024**2)
    raw=data.decode('utf-16' if data[:2] in (b'\xff\xfe',b'\xfe\xff') else 'utf-8-sig')
    if '\0' in raw or re.search(r'<!\s*(DOCTYPE|ENTITY)',raw,re.I):raise ValueError('Only event XML supported')
    tree=ET.fromstring(raw)
    for el in tree.iter():el.tag=el.tag.split('}')[-1]
    rows=[]
    for event in tree.iter('Event'):
        if len(rows)>=5000:raise ValueError('Maximum 5000 events')
        system=event.find('System')
        if system is None:continue
        def attr(tag,key):
            node=system.find(tag)
            return node.get(key,'') if node is not None else ''
        fields={n.get('Name',str(i)):n.text or '' for i,n in enumerate(event.findall('./EventData/Data'))}
        d=dict(utc=attr('TimeCreated','SystemTime') or fields.get('UtcTime',''),provider=attr('Provider','Name'),
            pid=fields.get('ProcessId',attr('Execution','ProcessID')),application=fields.get('Image',''),module=fields.get('ImageLoaded',''),
            machine=system.findtext('Computer'),event_id=system.findtext('EventID'),fields=fields)
        d['provider']=d['provider'] or attr('Provider','Guid')
        d['task']=event.findtext('RenderingInfo/Task') or ''
        if d['utc']:
            try:
                instant=datetime.fromisoformat(d['utc'])
                if instant.tzinfo:d['utc']=instant.astimezone(timezone.utc).isoformat()
            except ValueError:pass
        if not d['application']:d['application']=d['provider']+' '+d['task']
        if event.find('UserData') is not None:d['user_data']=ET.tostring(event.find('UserData'),encoding='unicode')[:8192]
        rows.append(row(str(d['event_id']),d['module'] or d['application'] or d['provider'],d['utc'],d))
    if not rows:raise ValueError('No decoded events')
    rows.sort(key=lambda r:r['info'])
    return report('Event log',path.name,f'{len(rows)} decoded records',rows,xml_sha256=digest(data))

def export_events(doc,dest):
    if doc['kind'] not in ('Timeline','Event log','Sysmon'):raise ValueError('Expected timeline')
    dest.mkdir(parents=True,exist_ok=True)
    file=dest/(uuid.uuid4().hex+'.csv')
    cols='utc machine provider event_id pid application module sha256'.split()
    with file.open('x',encoding='utf-8-sig',newline='') as f:
        writer=csv.writer(f)
        writer.writerow(cols)
        for r in doc['rows']:
            values=[str(r['detail'].get(c) or '') for c in cols]
            writer.writerow(["'"+v if v.lstrip().startswith(('=','+','-','@')) else v for v in values])
    return dict(file=str(file))

def search(folder,q):
    from common import connect
    from contextlib import closing
    q=q.strip().casefold()
    if not q:return dict(matches=[])
    with closing(connect(folder)) as db:
        db.create_function('has',1,lambda text:int(q in text.casefold()))
        result=[]
        for table in ('reports','revisions'):
            for key,body in db.execute('SELECT id,doc FROM '+table+' WHERE has(doc) ORDER BY rowid DESC LIMIT 100'):
                d=json.loads(body)
                result.append(dict(id=key,title=d['title'],kind=d['kind'],rev=d.get('rev')))
        return dict(matches=result)

def lineage(reports,lookup):
    rows=[]
    for r in reports[::-1]:
        if r['kind']!='Inspector':continue
        d=lookup(r['id'])
        m=d['evidence']
        rows.append(row(m['authenticode']['status'],d['title'],d['created'],dict(id=r['id'],**{k:m.get(k) for k in ('sha256','pdb','versions','authenticode','pe_timestamp','toolchain')})))
    return report('Provenance','PE inventory','Local inspection history · ordered by observation time',rows,links=[r['detail']['id'] for r in rows])

def performance(path):
    from fleetstats import load,summary
    return summary(*load(path))
