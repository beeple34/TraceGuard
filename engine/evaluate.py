from collections import Counter, defaultdict
from pathlib import Path
import json
import hashlib
import statistics
import sys


def evaluate(path):
    path=Path(path)
    blob=path.read_bytes()
    events=list(map(json.loads,blob.splitlines()))
    imports=json.loads(path.with_suffix('.imports.json').read_text())
    refs=defaultdict(set)
    apps=defaultdict(dict)
    seen=set()
    for e in events:
        key=(e['tool'],e['release'],e['repeat'])
        if key in seen or e['exit_code'] or len(e['modules'])!=3:raise ValueError('Duplicate or incomplete launch')
        seen.add(key)
        if e['split']!=('calibration' if e['repeat']<=2 else 'evaluation'):raise ValueError('Split mismatch')
        if e['split']=='calibration':refs[key[:2]].update(e['modules'].items())
        if apps[e['tool']].setdefault(e['release'],e['exe_sha256'])!=e['exe_sha256']:raise ValueError('Build changed')
    if len(apps)!=31 or seen!={(a,v,i) for a in apps for v in (1,2) for i in range(1,18)}:raise ValueError('Incomplete series')
    if len({x for a in apps.values() for x in a.values()})!=62:raise ValueError('Non-unique binaries')
    counts=Counter()
    for e in events:
        if e['split']!='evaluation':continue
        tool=e['tool']
        for name,sha in e['modules'].items():
            counts['total']+=1
            counts['imports']+=name not in imports[e['exe_sha256']]
            counts['first']+=(name,sha) not in refs[tool,1]
            counts['scoped']+=(name,sha) not in refs[tool,e['release']]
    changes=[]
    for app in sorted(apps):
        v1=dict(refs[app,1])
        v2=dict(refs[app,2])
        changes.append(dict(name=app,changed=[n for n in sorted(v1.keys()|v2.keys()) if v1.get(n)!=v2.get(n)],
                            output_variants=len({e['output_sha256'] for e in events if e['tool']==app}),builds=apps[app]))
    return dict(launches=len(events),modules=sum(len(e['modules']) for e in events),
                calibration=sum(e['split']=='calibration' for e in events),counts=dict(counts),tools=changes,
                median_ms=statistics.median(e['elapsed_ms'] for e in events),sha256=hashlib.sha256(blob).hexdigest())


if __name__=='__main__':
    print(json.dumps(evaluate(Path(sys.argv[1])),indent=2))
