"""TraceGuard CLI and desktop subprocess boundary. No network listener."""
import sys
from pathlib import Path
import argparse
import html
import json

import time
import uuid
from contextlib import closing

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT/'engine'),str(ROOT/'build/analysis'),str(ROOT/'build/vendor')]
from common import connect, pretty, now, digest
from study import run_study
from detect import telemetry
from binaries import binary, crash


def fetch(db, key):
    record=db.execute('SELECT doc FROM reports WHERE id=?',(key,)).fetchone()
    if not record:
        raise ValueError('Select an existing report')
    doc=json.loads(record[0])
    doc['notes']=[dict(x) for x in db.execute('SELECT created,body FROM notes WHERE id=? ORDER BY rowid',(key,))]
    return doc


def export(doc, dest):
    directory=dest/(doc['id']+'-'+uuid.uuid4().hex[:8])
    directory.mkdir(parents=True)
    (directory/'report.json').write_text(pretty(doc),encoding='utf-8')
    content=pretty(dict(evidence=doc['evidence'],notes=doc['notes']))
    title=doc['kind']+' / '+doc['title']
    md=['# TraceGuard', '', '    '+title.replace('\n',' '), '', doc['summary'], '', '## Evidence and notes', '']
    md += ['    '+line for line in content.splitlines()]
    md += ['','## Observations','']
    md += ['    '+line for line in pretty(doc['rows']).splitlines()]
    (directory/'report.md').write_text('\n'.join(md),encoding='utf-8')
    esc=html.escape
    rendered=['''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
    <title>TraceGuard research report</title><style>body{max-width:1060px;margin:48px auto;padding:0 24px;font:16px/1.6 Segoe UI,sans-serif;color:#14243c}
    h1{letter-spacing:-1px}strong{color:#08796c}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eff4f7;padding:18px}
    details{padding:10px 0;border-bottom:1px solid #dfe7ed}summary{cursor:pointer}small{color:#45647b}</style>''',
    '<strong>TRACEGUARD / RESEARCH REPORT</strong><h1>'+esc(title)+'</h1><small>'+esc(doc['created'])+' · '+esc(doc['id'])+'</small>',
    '<p>'+esc(doc['summary'])+'</p><h2>Evidence and notes</h2><pre>'+esc(content)+'</pre><h2>Observations</h2>']
    for entry in doc['rows']:
        rendered.append('<details><summary><strong>'+esc(entry['status'])+'</strong> · '+esc(entry['name'])+' — '+esc(entry['info'])+
                        '</summary><pre>'+esc(pretty(entry['detail']))+'</pre></details>')
    (directory/'report.html').write_text('\n'.join(rendered)+'</html>',encoding='utf-8')
    return dict(directory=str(directory),file=str(directory/'report.html'))


def dispatch(req, folder=ROOT/'data', dest=ROOT/'reports'):
    op=req['op']
    if op=='studio':
        from studio import execute
        return execute(req,folder,dest,dispatch)
    args=req.get('files',[])
    with closing(connect(folder)) as db:
        if op=='list':
            return dict(items=[dict(r) for r in db.execute('SELECT id,created,kind,title FROM reports ORDER BY rowid DESC')])
        if op in ('open','export','note'):
            doc=fetch(db,req['id'])
            if op=='export':
                return export(doc,dest)
            if op=='open':
                return doc
            body=req['body'].strip()
            if not 1<=len(body)<=8000:
                raise ValueError('Write a note of 1–8000 characters')
            with db:
                db.execute('INSERT INTO notes VALUES(?,?,?)',(req['id'],now(),body))
            return fetch(db,req['id'])
        begin=time.perf_counter()
        if op=='record':
            doc=req['doc']
        elif op=='study':
            doc=run_study(req.get('repeats',3))
        elif op=='demo':
            doc=telemetry(ROOT/'fixtures/reference.xml',ROOT/'fixtures/observed.xml')
            doc['title']='Synthetic Sysmon example'
            doc['evidence']['source']='Synthetic XML, no actual Sysmon logs'
        elif op=='logs' and len(args)==2:
            doc=telemetry(*args)
        elif op=='pe' and len(args) in (1,2):
            doc=binary(*args)
        elif op=='crash' and len(args)==1:
            doc=crash(args[0])
        else:
            raise ValueError('Unknown command or invalid file count')
        doc.update(id=uuid.uuid4().hex,elapsed_ms=round((time.perf_counter()-begin)*1000,2),schema_version=1)
        encoded=pretty(doc)
        if len(encoded.encode('utf-8'))>24*1024**2:
            raise ValueError('Result exceeds 24 MiB. Select smaller inputs.')
        with db:
            db.execute('INSERT INTO reports VALUES(?,?,?,?,?)',(doc['id'],doc['created'],doc['kind'],doc['title'],encoded))
        return fetch(db,doc['id'])


def main():
    parser=argparse.ArgumentParser(description='TraceGuard local analysis')
    parser.add_argument('op',choices=['study','demo','logs','pe','crash','open','note','list','export','desktop','studio'])
    parser.add_argument('files',nargs='*')
    parser.add_argument('--id')
    parser.add_argument('--body')
    parser.add_argument('--repeats',type=int,default=3)
    args=parser.parse_args()
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
    try:
        req=json.loads(sys.stdin.buffer.read(4*1024*1024).decode('utf-8-sig')) if args.op in ('studio','desktop') else vars(args)
        if args.op=='studio':
            req['op']='studio'
        import os,re
        session=os.environ.get('TRACEGUARD_TEST_SESSION','')
        if args.op=='studio' and re.fullmatch('[a-f0-9]{32}',session):
            isolated=ROOT/'work'/session
            result=dispatch(req,isolated/'data',isolated/'reports')
        else:
            result=dispatch(req)
        print(pretty(result))
    except Exception as exc:
        print(f'{type(exc).__name__} — {exc}',file=sys.stderr)
        return 1
    return 0


if __name__=='__main__':
    sys.exit(main())
