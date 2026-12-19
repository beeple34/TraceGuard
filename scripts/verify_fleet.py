
"""Independent of TraceGuard modules. Verify the released records or a fresh run."""
import json,sys,hashlib,random,statistics
from pathlib import Path
from collections import Counter
ROOT=Path(__file__).resolve().parents[1]
def audit(path,published):
    raw=path.read_bytes()
    if published and hashlib.sha256(raw).hexdigest()!=path.with_suffix('.sha256').read_text().split()[0]:
        raise ValueError('Digest mismatch')
    header,*rows=map(json.loads,raw.splitlines())
    builds=header['builds']
    held='diffutils dos2unix findutils grep ninja sed tar xz'.split()
    if len(set(x['exe'] for x in builds))!=435 or len(builds)!=435 or len(rows)!=10440:raise ValueError('Wrong cohort size')
    if len(set(b['tool'] for b in builds))!=136 or len(set(b['family'] for b in builds))!=17:raise ValueError('Family count')
    allowed=json.loads((ROOT/'scripts/fleet.lock.json').read_text())
    reference=set()
    for i,r in enumerate(rows):
        meta=builds[i%435]
        if (r['exe'],r['exit'],r['repeat'])!=(meta['exe'],0,i//435+1):raise ValueError(i)
        if meta['package'] not in allowed or meta['family']!=meta['package'].split('-')[0]:raise ValueError(meta)
        if (meta['family'] in held)!=(meta['split']=='held-out'):raise ValueError('Leakage')
        if r['dll']!=sorted(set(r['dll'])):raise ValueError('Duplicated mapping')
        if meta['family'] not in held:reference.update(r['dll'])
    groups={k:Counter() for k in held}
    for i,r in enumerate(rows):
        b=builds[i%435]
        if b['family'] in groups:
            c=groups[b['family']]
            dll=set(r['dll'])
            c.update(executions=1,total=len(dll),outside_imports=len(dll-set(b['imports'])),unseen=len(dll-reference))
    total=sum(groups.values(),Counter())
    n=sum(len(x['dll']) for x in rows)
    print('All observations',n,'held-out',dict(total))
    if published and (n,total['total'],total['unseen'],total['outside_imports'])!=(125987,17898,527,12789):raise ValueError('Unexpected published totals')
    for key in ('unseen','outside_imports'):
        rates=[g[key]/g['total'] for g in groups.values()]
        rng=random.Random(301)
        vals=sorted(statistics.mean(rng.choices(rates,k=8)) for i in range(4000))
        print(key,statistics.mean(rates),'percentile endpoints',vals[99],vals[3899])
    for key in ('wall_ms','cpu_ms','peak_bytes'):
        print(key,'median',statistics.median(r[key] for r in rows))
if __name__=='__main__':
    audit(Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/'research/fleet.jsonl',len(sys.argv)==1)
