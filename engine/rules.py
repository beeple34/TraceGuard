from pathlib import Path
import re, sqlite3, time
from common import read, digest, report, row
from study import metrics

SIGMA="""title: Additional library in the teaching app
logsource:
    category: image_load
    product: windows
detection:
    selection:
        EventID: 7
        ImageLoaded|endswith: extra.dll
    condition: selection
level: medium
"""
YARA="""rule TraceGuardFixture {
    meta:
        description = "TraceGuard teaching DLL marker"
    strings:
        $sensor = "SensorVersion" ascii
    condition:
        $sensor
}
"""


def compile_rule(kind,source):
    if not 1<=len(source)<=32000:
        raise ValueError('Rule length must be 1–32000')
    if kind=='YARA':
        import yara
        return yara.compile(source=source,includes=False)
    if kind!='Sigma':raise ValueError('Select Sigma or YARA')
    import yaml
    from sigma.collection import SigmaCollection
    from sigma.backends.sqlite import sqliteBackend
    if any(isinstance(t,yaml.tokens.AliasToken) for t in yaml.scan(source)):
        raise ValueError('No YAML aliases')
    rule=yaml.safe_load(source)
    if not isinstance(rule,dict) or 'correlation' in rule or 'action' in rule:raise ValueError('One event rule required')
    log=rule.get('logsource',{})
    if log.get('product','windows')!='windows' or log.get('service','sysmon')!='sysmon':
        raise ValueError('Only Windows Sysmon data is mapped')
    category=log.get('category')
    categories={'image_load':7,'process_creation':1,'process_termination':5}
    if category and category not in categories:raise ValueError('Use image_load, process_creation or process_termination')
    queries=sqliteBackend().convert(SigmaCollection.from_yaml(source))
    if len(queries)!=1 or not queries[0].startswith('SELECT * FROM logs WHERE '):
        raise ValueError('One SQLite event selection required')
    return queries[0],categories.get(category)


def match_events(compiled,rows):
    query,category=compiled
    data=[]
    for i,r in enumerate(rows):
        e=r['detail']
        if category and e.get('event_id',7)!=category:continue
        fields={k.lower():v for k,v in e.get('fields',{}).items() if isinstance(k,str) and re.fullmatch('[a-zA-Z][a-zA-Z0-9_]{0,80}',k)}
        fields.update(eventid=e.get('event_id',7),image=e.get('application'),imageloaded=e.get('module'),tg_index=i)
        data.append(fields)
    if not data:return set()
    columns=sorted(set().union(*(e.keys() for e in data)))
    if len(columns)>128:raise ValueError('Too many log fields')
    db=sqlite3.connect(':memory:')
    try:
        db.execute('CREATE TABLE logs ('+','.join('"'+k+'"' for k in columns)+')')
        db.executemany('INSERT INTO logs VALUES ('+','.join('?'*len(columns))+')',[[e.get(k) for k in columns] for e in data])
        db.execute('PRAGMA query_only=ON')
        deadline=time.monotonic()+3
        db.set_progress_handler(lambda:int(time.monotonic()>deadline),5000)
        def permit(op,a,b,*rest):
            ok=(op==sqlite3.SQLITE_SELECT or (op==sqlite3.SQLITE_READ and a=='logs')
                or (op==sqlite3.SQLITE_FUNCTION and b in ('like','glob','lower','upper','length','substr','instr')))
            return sqlite3.SQLITE_OK if ok else sqlite3.SQLITE_DENY
        db.set_authorizer(permit)
        return {r[columns.index('tg_index')] for r in db.execute(query)}
    finally:
        db.close()


def apply_rule(req,doc=None):
    kind=req['type']
    source=req['source']
    compiled=compile_rule(kind,source)
    if req.get('check'):
        return {'valid':True,'translation':compiled[0] if kind=='Sigma' else 'YARA compiled · includes disabled'}
    level=req.get('level','medium')
    if level not in ('low','medium','high','critical'):raise ValueError('Unknown priority')
    identity=dict(rule=source,rule_sha256=digest(source.encode()),priority=level,rule_type=kind)
    if kind=='YARA':
        path=Path(req['files'][0])
        data=read(path,64*1024**2)
        matches=compiled.match(data=data,timeout=10)
        rows=[row('Review',m.rule,level,dict(rule=m.rule,meta=m.meta,tags=m.tags,
                     strings=[dict(id=s.identifier,offsets=[i.offset for i in s.instances[:50]]) for s in m.strings[:100]])) for m in matches]
        identity.update(file_sha256=digest(data),filename=path.name)
    else:
        if doc['kind'] not in ('Sysmon','Timeline'):raise ValueError('Select a Sysmon or Timeline report')
        hits=match_events(compiled,doc['rows'])
        rows=[row('Review',doc['rows'][i]['name'],level,dict(index=i,event=doc['rows'][i]['detail'],matched_query=compiled[0])) for i in sorted(hits)]
        identity.update(links=[doc['id']],input_rows=len(doc['rows']),query=compiled[0])
    return report('Alerts',req.get('title') or kind, f'{len(rows)} matches · {kind} · {level}',rows,**identity)


def benchmark(doc):
    records=[r['detail'] for r in doc['rows']]
    if doc['kind']!='Study':raise ValueError('Select a controlled study')
    rows=[]
    for rule in ('static_imports','frozen_v1','versioned'):
        m=metrics(records,rule)
        den=2*m['tp']+m['fp']+m['fn']
        m['f1']=2*m['tp']/den if den else None
        rows.append(row('Metric',rule,'Controlled observations',m))
    return report('Benchmark','Detection quality','Confusion matrices · controlled labels only',rows,links=[doc['id']])
