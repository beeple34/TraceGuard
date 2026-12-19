"""Versioned, capability-limited projection of a report into a separate worker."""
import json,sys,subprocess,re,os
from common import ROOT,digest,read,row,report

def installed():
    result=[]
    for file in sorted((ROOT/'plugins').glob('*/manifest.json')):
        name=file.parent.name
        if not re.fullmatch('[a-z][a-z0-9_]{0,40}',name):continue
        manifest=read(file,4096)
        obj=json.loads(manifest)
        if obj['api']!=1 or obj['permission'] not in ('summary','rows','details'):raise ValueError('Unsupported plugin contract')
        source=read(file.parent/'plugin.py',16384)
        result.append(dict(id=name,title=str(obj['title'])[:100],permission=obj['permission'],api=1,sha=digest(manifest+b'\0'+source)))
    return result

def execute(doc,req):
    p=next((x for x in installed() if x['id']==req['plugin']),None)
    if not p or req.get('approved')!=p['sha']:raise ValueError('Review current plugin and grant permission')
    path=ROOT/'plugins'/p['id']
    src=read(path/'plugin.py',16384)
    if digest(read(path/'manifest.json',4096)+b'\0'+src)!=p['sha']:raise ValueError('Plugin changed')
    payload=dict(kind=doc['kind'],summary=doc['summary'],count=len(doc['rows']))
    if p['permission']!='summary':
        payload['rows']=[{k:v for k,v in r.items() if k!='detail' or p['permission']=='details'} for r in doc['rows']]
    proc=subprocess.run([sys.executable,'-I','-S',str(ROOT/'sdk/worker.py')],input=json.dumps([src.decode(),payload]).encode(),
        capture_output=True,timeout=8,creationflags=subprocess.CREATE_NO_WINDOW,cwd=ROOT/'sdk',env={'SystemRoot':os.environ['SystemRoot']})
    if proc.returncode:raise ValueError('Plugin rejected: '+proc.stderr.decode('utf8','replace')[-250:])
    items=json.loads(proc.stdout)
    rows=[row('Plugin',d['name'],d['info'],dict(plugin=p['id'])) for d in items]
    return report('Plugin',p['title'],str(len(rows))+' results',rows,links=[doc['id']],plugin=p)
