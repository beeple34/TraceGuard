from contextlib import closing
from pathlib import Path
import json
import re
import sqlite3
import uuid
import zipfile
import html
from common import now, pretty, read, digest
from common import connect

STATES=['Hypothesis','Observed','Verified','Reproduced','Rejected','Inconclusive']


def valid(key):
    if not isinstance(key,str) or not re.fullmatch('[a-f0-9]{32}',key):raise ValueError('Invalid record ID')
    return key


def clean(s,limit):
    if not isinstance(s,str) or not 1<=len(s.strip())<=limit:raise ValueError(f'Expected 1–{limit} characters')
    return s.strip()


def directory(root,project):
    if project=='default':return root
    folder=root/'projects'/valid(project)
    if not (folder/'name.txt').exists():raise ValueError('Unknown project')
    return folder


def projects(root):
    return [dict(id='default',name='TraceGuard Lab')]+[dict(id=p.parent.name,name=p.read_text('utf-8'))
            for p in (root/'projects').glob('*/name.txt') if re.fullmatch('[a-f0-9]{32}',p.parent.name)]


def create(root,name):
    name=clean(name,80)
    folder=root/'projects'/uuid.uuid4().hex
    folder.mkdir(parents=True)
    (folder/'name.txt').write_text(name,encoding='utf-8')
    return dict(id=folder.name)


def prepare(folder):
    db=connect(folder)
    db.execute('CREATE TABLE IF NOT EXISTS revisions(id TEXT, rev INTEGER, kind TEXT, created TEXT, doc TEXT, PRIMARY KEY(id,rev))')
    db.commit()
    return db


def revisions(db,all_versions=False):
    sql='SELECT doc FROM revisions'
    if not all_versions:sql+=' WHERE (id,rev) IN (SELECT id,MAX(rev) FROM revisions GROUP BY id)'
    return [json.loads(r[0]) for r in db.execute(sql+' ORDER BY rowid DESC')]


def attachment(folder,path):
    data=read(path,8*1024**2)
    folder=folder/'objects'
    folder.mkdir(exist_ok=True)
    sha=digest(data)
    if not (folder/sha).exists():(folder/sha).write_bytes(data)
    return dict(name=Path(path).name,sha256=sha,size=len(data))


def validate_item(d):
    valid(d['id'])
    if d['kind'] not in ('Rule','Note','Baseline','Assessment'):raise ValueError('Unknown type')
    clean(d['title'],180)
    clean(d['body'],32000)
    if d['status'] not in STATES:raise ValueError('Unknown status')
    if not isinstance(d['links'],list) or len(d['links'])>100:raise ValueError('Invalid links')
    for key in d['links']:valid(key)
    for a in d['attachments']:
        if not re.fullmatch('[a-f0-9]{64}',a['sha256']):raise ValueError('Invalid attachment hash')
        clean(a['name'],260)
    if type(d.get('confidence',0))!=int or not 0<=d.get('confidence',0)<=100:raise ValueError('Confidence must be 0..100')
    if 'references' in d and (not isinstance(d['references'],str) or len(d['references'])>6000):raise ValueError('Bibliography too long')
    if d['kind']=='Rule' and d['type'] not in ('Sigma','YARA'):raise ValueError('Unknown rule type')
    if d['kind']=='Assessment' and d['verdict'] not in ('False positive','True positive','Unresolved'):raise ValueError('Unknown verdict')


def save(folder,req):
    key=valid(req['id']) if req.get('id') else uuid.uuid4().hex
    with closing(prepare(folder)) as db,db:
        db.execute('BEGIN IMMEDIATE')
        last=db.execute('SELECT doc FROM revisions WHERE id=? ORDER BY rev DESC LIMIT 1',(key,)).fetchone()
        prev=json.loads(last[0]) if last else {}
        if prev.get('rev',0)!=req.get('rev',0):raise ValueError('Conflict. Reopen the current revision.')
        item={k:req[k] for k in ('kind','title','body','status','links','type','level','verdict','index','confidence','references') if k in req}
        item.update(id=key,rev=prev.get('rev',0)+1,created=now(),attachments=prev.get('attachments',[]))
        if prev and item['kind']!=prev['kind']:raise ValueError('Record type is immutable')
        for path in req.get('files',[]):item['attachments'].append(attachment(folder,path))
        validate_item(item)
        for link in item['links']:
            if not db.execute('SELECT 1 FROM reports WHERE id=?',(link,)).fetchone():raise ValueError('Unknown report')
        db.execute('INSERT INTO revisions VALUES(?,?,?,?,?)',(key,item['rev'],item['kind'],item['created'],pretty(item)))
        return item


def bundle(folder,dest,name):
    dest.mkdir(exist_ok=True,parents=True)
    file=dest/(uuid.uuid4().hex+'.tgproject')
    with closing(prepare(folder)) as db:
        db.execute('BEGIN')
        items=revisions(db,True)[::-1]
        docs=[json.loads(r[0]) for r in db.execute('SELECT doc FROM reports ORDER BY rowid')]
        notes=[dict(r) for r in db.execute('SELECT * FROM notes ORDER BY rowid')]
    raw=pretty(dict(schema=2,name=name,items=items,reports=docs,notes=notes)).encode()
    objects={a['sha256'] for item in items for a in item['attachments']}
    if len(raw)+sum((folder/'objects'/k).stat().st_size for k in objects)>100*1024**2:raise ValueError('Project exceeds 100 MiB')
    with zipfile.ZipFile(file,'x',zipfile.ZIP_DEFLATED) as z:
        z.writestr('records.json',raw)
        z.writestr('records.sha256',digest(raw))
        for sha in objects:
            data=read(folder/'objects'/sha,8*1024**2)
            if digest(data)!=sha:raise ValueError('Attachment changed')
            z.writestr(sha,data)
    return dict(file=str(file))


def restore(root,file):
    with zipfile.ZipFile(file) as z:
        if sum(i.file_size for i in z.infolist())>101*1024**2 or len(z.namelist())!=len(set(z.namelist())):raise ValueError('Invalid bundle size or duplicate members')
        raw=z.read('records.json')
        if digest(raw)!=z.read('records.sha256').decode():raise ValueError('Archive checksum mismatch')
        doc=json.loads(raw)
        if doc['schema']!=2:raise ValueError('Unsupported archive')
        name=clean(doc['name'],80)
        folder=root/'projects'/uuid.uuid4().hex
        (folder/'objects').mkdir(parents=True)
        with closing(prepare(folder)) as db,db:
            for d in doc['reports']:
                valid(d['id'])
                if not isinstance(d['rows'],list) or not isinstance(d['evidence'],dict):raise ValueError('Bad report')
                db.execute('INSERT INTO reports VALUES(?,?,?,?,?)',(d['id'],d['created'],d['kind'],d['title'],pretty(d)))
            for n in doc['notes']:db.execute('INSERT INTO notes VALUES(?,?,?)',(valid(n['id']),n['created'],n['body']))
            for item in doc['items']:
                validate_item(item)
                for a in item['attachments']:
                    sha=a['sha256']
                    if z.getinfo(sha).file_size>8*1024**2:raise ValueError('Attachment too large')
                    data=z.read(sha)
                    if digest(data)!=sha:raise ValueError('Attachment checksum mismatch')
                    (folder/'objects'/sha).write_bytes(data)
                db.execute('INSERT INTO revisions VALUES(?,?,?,?,?)',(item['id'],item['rev'],item['kind'],item['created'],pretty(item)))
        (folder/'name.txt').write_text(name,encoding='utf-8')
        return dict(id=folder.name)


def paper(folder,dest,name):
    from notebook import render
    dest.mkdir(exist_ok=True,parents=True)
    base=dest/uuid.uuid4().hex
    text=['# '+name,'Generated '+now(),'## Research notes']
    with closing(prepare(folder)) as db:
        for i in revisions(db):
            if i['kind'] not in ('Note','Assessment'):continue
            if i['kind']=='Assessment':
                text+=['**'+i['verdict']+'** · observation '+str(i['index']+1)]
            text+=['### '+i['title'],i['status']+' · revision '+str(i['rev']),i['body'],'Evidence  '+', '.join(i['links'])]
            if 'confidence' in i:text+=['Confidence '+str(i['confidence'])+'%']
            if i.get('references'):text+=['#### References',i['references']]
        text+=['## Evidence register']
        for r in db.execute('SELECT doc FROM reports'):
            d=json.loads(r[0])
            text+=['### '+d['title'],d['id']+' · '+d['created'],d['summary']]
            if d['kind']=='Benchmark':
                text+=['    '+line for line in pretty(d['rows']).splitlines()]
    md='\n\n'.join(text)
    base.with_suffix('.md').write_text(md,encoding='utf-8')
    rendered=render(md)
    base.with_suffix('.html').write_text("""<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy"
      content="default-src 'none';style-src 'unsafe-inline'"><title>TraceGuard research</title>
      <style>body{margin:50px auto;max-width:860px;font:17px/1.6 Segoe UI;color:#1c2b37}h2{color:#087160}pre{white-space:pre-wrap}table{border-collapse:collapse}td,th{border:1px solid #acbac0;padding:6px}*{print-color-adjust:exact;overflow-wrap:anywhere}</style>"""+rendered,encoding='utf-8')
    return dict(file=str(base.with_suffix('.html')))
