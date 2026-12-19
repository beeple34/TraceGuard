from contextlib import closing
import json
import uuid
from pathlib import Path
import inspectors, workspace as ws, rules
from common import ROOT, digest, read, pretty, row, report
from detect import assess, norm


def against(base,observed):
    profiles={}
    for r in base['rows']:
        d=r['detail']
        if not d.get('module'):continue
        ref=profiles.setdefault(((d.get('machine') or '').lower(),norm(d['application'])),{}).setdefault(norm(d['module']),set())
        if d.get('sha256'):ref.add(d['sha256'])
    rows=[]
    for r in observed['rows']:
        d=r['detail']
        if not d.get('module'):continue
        app=((d.get('machine') or '').lower(),norm(d['application']))
        state,reason=assess(profiles.get(app),d['module'],d.get('sha256'))
        rows.append(row(state,d['module'],reason,d))
    return report('Sysmon',observed['title'],f"{sum(r['status']=='Review' for r in rows)} review / {len(rows)} DLL events",rows,links=[base['id'],observed['id']])


def execute(req,root,dest,dispatch):
    action=req['action']
    project=req.get('project','default')
    folder=ws.directory(root,project)
    if project!='default':dest=dest/project
    args=req.get('files',[])
    def call(op,**kwargs):return dispatch(dict(op=op,**kwargs),folder,dest)
    def get(key):return call('open',id=ws.valid(key))
    def record(doc):return call('record',doc=doc)
    import lab,forensics,addons,notebook
    if action=='search':return lab.search(folder,req['query'])
    if action=='performance':return lab.performance(ROOT/'research/fleet.jsonl')
    if action=='plugin':return record(addons.execute(get(req['id']),req))
    if action=='plugins':return dict(items=addons.installed())
    if action=='eventlog':return record(lab.eventlog(args[0]))
    if action=='csv':return lab.export_events(get(req['id']),dest)
    if action=='similarity':return record(lab.similarity(get(req['left']),get(req['right'])))
    if action=='lineage':return record(lab.lineage(call('list')['items'],get))
    if action in ('groups','regression'):
        docs=[get(x['id']) for x in call('list')['items'][::-1] if x['kind']=='Crash']
        if action=='regression':return record(forensics.regression(docs,req['exposures']))
        return record(forensics.cohort(docs))
    if action in ('crash','sample'):
        doc=forensics.sample() if action=='sample' else forensics.analyze(args[0],req.get('online') is True)
        doc['evidence']['build']='fixture-v3' if action=='sample' else (req.get('build') or 'Unknown')[:100]
        return record(doc)
    if action=='create':return ws.create(root,req['name'])
    if action=='restore':return ws.restore(root,args[0])
    if action=='state':
        with closing(ws.prepare(folder)) as db:
            items=ws.revisions(db)
            reports=call('list')['items']
            edges={r[0]:json.loads(r[1]) for r in db.execute("SELECT id,json_extract(doc,'$.evidence.links') FROM reports WHERE json_type(doc,'$.evidence.links')='array'")}
            for r in reports:r['links']=edges.get(r['id'],[])
        return dict(projects=ws.projects(root),reports=reports,items=items,states=ws.STATES,
                    templates=dict(Sigma=rules.SIGMA,YARA=rules.YARA))
    if action=='history':
        with closing(ws.prepare(folder)) as db:
            return dict(items=[x for x in ws.revisions(db,True) if x['id']==req['id']])
    if action=='save':
        if req['kind']=='Rule':rules.compile_rule(req['type'],req['body'])
        return ws.save(folder,req)
    if action=='attachment':
        with closing(ws.prepare(folder)) as db:
            a=next(x for item in ws.revisions(db) for x in item['attachments'] if x['sha256']==req['sha'])
        data=read(folder/'objects'/a['sha256'],8*1024**2)
        if digest(data)!=a['sha256']:raise ValueError('Integrity error')
        dest.mkdir(exist_ok=True,parents=True)
        suffix=Path(a['name']).suffix.lower()
        out=dest/(uuid.uuid4().hex+(suffix if suffix in ('.png','.jpg','.jpeg','.txt','.md','.csv','.json','.pdf') else '.bin'))
        out.write_bytes(data)
        return dict(file=str(out))
    if action in ('paper','bundle'):
        name=next(p['name'] for p in ws.projects(root) if p['id']==project)
        return (ws.paper if action=='paper' else ws.bundle)(folder,dest,name)
    if action in ('open','export'):return call(action,id=ws.valid(req['id']))
    if action in ('study','demo','logs','pe'):return call(action,files=args)
    if action=='scan':return record(inspectors.scan(args[0]))
    if action=='page':return inspectors.page(args[0],get(req['id'])['evidence']['sha256'],req['mode'],int(req['offset']),req.get('query',''))
    if action=='sbom':return inspectors.sbom(get(req['id']),dest)
    if action=='timeline':return record(inspectors.timeline(args[0] if args else ROOT/'fixtures/timeline.xml'))
    if action in ('compare','against'):
        docs=[get(req[k]) for k in ('left','right')]
        return record((inspectors.compare_runs if action=='compare' else against)(*docs))
    if action=='testRule':
        doc=get(req['id']) if req['type']=='Sigma' and not req.get('check') else None
        result=rules.apply_rule(req,doc)
        return result if req.get('check') else record(result)
    if action=='ruleDiff':
        a,b=[get(req[k]) for k in ('left','right')]
        ma,mb=a['evidence'],b['evidence']
        if a['kind']!='Alerts' or b['kind']!='Alerts' or ma['rule_type']!=mb['rule_type'] or (ma.get('links'),ma.get('file_sha256'))!=(mb.get('links'),mb.get('file_sha256')):
            raise ValueError('Choose two rule runs for the same source')
        def hits(doc):
            return {str(r['detail'].get('index',r['name'])):r for r in doc['rows']}
        x,y=hits(a),hits(b)
        rows=[row('Added' if k not in x else 'Removed' if k not in y else 'Match',(x.get(k) or y[k])['name'],k,dict(before=x.get(k),after=y.get(k))) for k in sorted(x.keys()|y.keys())]
        return record(report('Rule diff','Rule comparison',f'{len(x)} → {len(y)} matches',rows,links=[a['id'],b['id']],before=ma['rule'],after=mb['rule']))
    if action=='benchmark':return record(rules.benchmark(get(req['id'])))
    if action=='markdown':
        return dict(html=notebook.render(req['text'][:32000]))
    if action=='repeat':
        first=get(req['id'])
        if first['kind']!='Study':raise ValueError('Only controlled studies are replayed')
        second=call('study',repeats=first['evidence']['repeats'])
        def stable(d):
            return [{k:v for k,v in r['detail'].items() if k not in ('pid','elapsed_ms','captured_utc')} for r in d['rows']]
        same=stable(first)==stable(second) and first['evidence']['manifest']==second['evidence']['manifest']
        return record(report('Reproducibility','Repeat study','Same stable observations' if same else 'Difference detected',
            [row('Match' if same else 'Review','Controlled study','Build identities, labels and module observations',
                 dict(original=first['evidence']['scores'],repeat=second['evidence']['scores']))],links=[first['id'],second['id']]))
    if action=='corpus':
        import evaluate
        return evaluate.evaluate(ROOT/'research/series.jsonl')
    raise ValueError('Unknown operation')
