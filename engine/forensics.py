"""Offline dump metadata and optional Microsoft Debugging Tools symbolization."""
from pathlib import Path
import os, re, struct, subprocess, uuid
from common import ROOT, digest, read, row, report
from binaries import crash

CDB=Path(os.environ['ProgramFiles(x86)'])/'Windows Kits/10/Debuggers/x64/cdb.exe'
REGS='rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15 rip'.split()

def context(data,pos,size):
    if not size:return {}
    if pos+size>len(data):raise ValueError('Truncated register context')
    if size<256 or struct.unpack_from('<I',data,pos+48)[0]&0xff0000!=0x100000:return {}
    return {k:hex(v) for k,v in zip(REGS,struct.unpack_from('<17Q',data,pos+120))}

def streams(data):
    count,directory=struct.unpack_from('<II',data,8)
    if count>4096 or directory+12*count>len(data):raise ValueError('Invalid stream directory')
    result={}
    for i in range(count):
        kind,size,p=struct.unpack_from('<III',data,directory+i*12)
        if p+size>len(data):raise ValueError('Invalid stream span')
        if kind in (3,6,10,16) and kind in result:raise ValueError('Duplicate stream')
        result[kind]=memoryview(data)[p:p+size]
    return result

def extra(doc,data):
    entries=streams(data)
    e=doc['evidence']
    size,at=struct.unpack_from('<II',entries[6],160)
    e['registers']=context(data,at,size)
    if 3 in entries:
        t=entries[3]
        count,=struct.unpack_from('<I',t)
        if count>4096 or 4+48*count>len(t):raise ValueError('Bad thread list')
        for i in range(count):
            tid,teb,stack,length,offset,size,at=struct.unpack_from('<I12xQQIIII',t,4+i*48)
            if offset+length>len(data):raise ValueError('Bad thread stack')
            regs=context(data,at,size)
            doc['rows'].append(row('Thread',str(tid),'Exception thread' if tid==e['thread'] else 'Snapshot',
                             dict(teb=hex(teb),stack=hex(stack),stack_bytes=length,registers=regs)))
    if 16 in entries:
        m=entries[16]
        start,width,count=struct.unpack_from('<IIQ',m)
        if width<48 or start<16 or count>30000 or start+count*width>len(m):raise ValueError('Bad memory map')
        for i in range(count):
            base,length,state,protect,kind=struct.unpack_from('<Q16xQIII',m,start+i*width)
            if length<1 or base+length>2**64:raise ValueError('Bad region')
            label={4096:'Commit',8192:'Reserve',65536:'Free'}.get(state,'Other')
            doc['rows'].append(row('Region',hex(base),label,dict(start=hex(base),end=hex(base+length),
                    bytes=length,state=label,protection=hex(protect),type=hex(kind))))
    if 10 in entries:
        lines=bytes(entries[10][:65536]).rstrip(b'\0').decode('utf8','replace').splitlines()
        if lines[:1]==['TraceGuard/v1']:e['events']=lines[1:129]

def frames(path,online=False):
    if not CDB.exists():return [],'Windows SDK x64 Debugging Tools missing'
    cache=ROOT/'symbols'
    cache.mkdir(exist_ok=True)
    symbols=str(cache)+';'+str(ROOT/'build/lab')
    if online:symbols+=';srv*'+str(cache/'public')+'*https://msdl.microsoft.com/download/symbols'
    args=[str(CDB),'-sins','-lines','-y',symbols,'-i',str(ROOT/'build/lab'),'-z',str(path.resolve()),
          '-c','.ecxr;kn 40;q']
    try:
        # Only pass Windows runtime settings to the debugger.
        debug_env={k:os.environ[k] for k in ('SystemRoot','WINDIR','PATH','TEMP','TMP','USERPROFILE',
                    'LOCALAPPDATA','APPDATA','PROGRAMDATA','ProgramFiles','ProgramFiles(x86)','COMSPEC') if k in os.environ}
        proc=subprocess.run(args,cwd=cache,env=debug_env,
                capture_output=True,timeout=140 if online else 35,creationflags=subprocess.CREATE_NO_WINDOW)
    except subprocess.TimeoutExpired:return [],'Symbol lookup timeout'
    text=proc.stdout.decode('mbcs','replace')
    found=[]
    for line in text.splitlines():
        m=re.match(r'^\s*([0-9a-f]{2})\s+(?:[0-9a-f\x60]+|\(Inline Function\))\s+[\da-f\x60-]+\s+(.+)$',line,re.I)
        if not m:continue
        symbol,_,source=m[2].partition(' [')
        loc=re.search(r'(.+) @ (\d+)\]',source)
        f=dict(symbol=symbol.strip(),module=re.split('[!+]',symbol)[0],index=int(m[1],16))
        if loc:f.update(source=loc[1],line=int(loc[2]))
        found.append(f)
    return found[:64],('CDB · '+str(len(found))+' frames') if found else 'Stack unavailable · CDB '+str(proc.returncode)

def analyze(path,online=False):
    path=Path(path)
    doc=crash(path)
    e=doc['evidence']
    if path.suffix.lower()!='.json':
        data=read(path,256*1024**2)
        if digest(data)!=e['sha256']:raise ValueError('Dump changed')
        extra(doc,data)
        stack,status=frames(path,online)
        if digest(read(path,256*1024**2))!=e['sha256']:raise ValueError('Dump changed during analysis')
        e['symbol_status']=status
        doc['rows'][1:1]=[row('Frame',f['symbol'],f.get('source','')+' '+str(f.get('line','')),f) for f in stack]
        doc['summary']=status+' · '+str(len(e['registers']))+' registers'
    e['signature']=signature(doc)
    e['frames']=[r['detail'] for r in doc['rows'] if r['status']=='Frame']
    for i,event in enumerate(e.get('events',[])):
        doc['rows'].append(row('Event',str(i+1),'Recorded before crash',event))
    return doc

def signature(doc):
    e=doc['evidence']
    names=[re.sub(r'\+0x[0-9a-f]+$','',str(r['name']),flags=re.I) for r in doc['rows'] if r['status']=='Frame' and '!' in str(r['name'])][:4]
    loc=e.get('location') or {}
    return str(e.get('exception'))+' · '+(' / '.join(names) or (str(loc.get('module'))+'+'+str(loc.get('rva')) if loc else e['sha256']))

def wilson(failures,total):
    if type(total)!=int or not 1<=total<=10**12 or not 0<=failures<=total:
        raise ValueError('Enter total launches including failures for each build')
    rate=failures/total
    z=1.959963984540054
    den=1+z*z/total
    center=(rate+z*z/(2*total))/den
    half=z*(rate*(1-rate)/total+z*z/(4*total*total))**0.5/den
    return dict(failures=failures,launches=total,rate=rate,interval=[max(0,center-half),min(1,center+half)])

def regression(docs,exposures):
    if len(exposures)!=2 or exposures[0]['build']==exposures[1]['build']:raise ValueError('Choose two different builds')
    sides=[[d for d in docs if d['evidence'].get('build')==side['build']] for side in exposures]
    for side in sides:
        if not side:raise ValueError('No crash evidence for build')
        if len(set(d['evidence']['sha256'] for d in side))!=len(side):raise ValueError('Duplicate dump. Check imports before comparing.')
    names=sorted({signature(d) for group in sides for d in group})
    rows=[]
    for name in [None]+names:
        metrics=[wilson(sum(name is None or signature(d)==name for d in group),x['launches']) for x,group in zip(exposures,sides)]
        a,b=metrics
        status='Review' if b['interval'][0]>a['interval'][1] else ('Increase' if b['rate']>a['rate'] else 'No increase')
        rows.append(row(status,name or 'All crashes',f"{a['rate']:.3%} → {b['rate']:.3%}",
                        dict(before=a,after=b,change_per_1000=1000*(b['rate']-a['rate']))))
    return report('Regression',' / '.join(x['build'] for x in exposures),'Wilson 95% intervals · one dump per failed launch assumed',rows,
                  links=[d['id'] for group in sides for d in group],exposures=exposures)

def cohort(docs):
    from collections import Counter
    if not docs or any(d['kind']!='Crash' for d in docs):raise ValueError('Select crash reports')
    versions=list(dict.fromkeys(d['evidence'].get('build','unknown') for d in docs))
    counts={v:Counter(signature(d) for d in docs if d['evidence'].get('build','unknown')==v) for v in versions}
    rows=[]
    for name in sorted(set().union(*counts.values())):
        hits=[d for d in docs if signature(d)==name]
        status='New' if len(versions)>1 and not counts[versions[0]][name] else 'Group'
        rows.append(row(status,name,str(len(hits))+' reports',dict(counts={v:c[name] for v,c in counts.items()},links=[d['id'] for d in hits])))
    return report('Crash groups','Crash signatures','New signatures are regression candidates. No launch denominators.',rows,
                  versions=versions,links=[d['id'] for d in docs])

def sample():
    out=ROOT/'work'/(uuid.uuid4().hex+'.dmp')
    out.parent.mkdir(exist_ok=True)
    subprocess.run([str(ROOT/'build/lab/fixture.exe'),str(out)],check=True,capture_output=True,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
    return analyze(out)
