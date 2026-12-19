"""Metrics for fixed Windows version probes. The unit of resampling is a package family."""
from collections import defaultdict, Counter
from statistics import median
import json, random, math, sys, hashlib
from pathlib import Path

def load(path):
    with Path(path).open(encoding='ascii') as f:
        meta=json.loads(next(f))['builds']
        jobs={x['exe']:x for x in meta}
        if len(jobs)!=len(meta):raise ValueError('Repeated executable')
        data=defaultdict(list)
        for line in f:
            r=json.loads(line)
            if r['exe'] not in jobs or r['exit']!=0 or r['repeat']!=len(data[r['exe']])+1:raise ValueError('Incomplete series')
            if not all(math.isfinite(r[k]) and r[k]>=0 for k in ('cpu_ms','wall_ms','peak_bytes')):raise ValueError('Bad measurement')
            if sorted(set(r['dll']))!=r['dll']:raise ValueError('Duplicate DLL')
            data[r['exe']].append(r)
    if set(data)!=set(jobs) or len({len(v) for v in data.values()})!=1:raise ValueError('Uneven repetitions')
    return jobs,data

def interval(values):
    rnd=random.Random(301)
    n=len(values)
    if not n:raise ValueError('Empty sample')
    boot=sorted(sum(rnd.choices(values,k=n))/n for _ in range(4000))
    return [round(boot[99],5),round(boot[3899],5)]

def summary(jobs,data):
    by=defaultdict(list)
    for k,b in jobs.items():by[b['split']].append(k)
    if set(by)!={'held-out','calibration'}:raise ValueError('Both splits required')
    train,test=by['calibration'],by['held-out']
    if {jobs[k]['family'] for k in train}&{jobs[k]['family'] for k in test}:raise ValueError('Split leakage')
    known={n for k in train for r in data[k] for n in r['dll']}
    totals=Counter()
    families=defaultdict(Counter)
    measurements=[]
    for k,b in jobs.items():
        runs=data[k]
        totals['runs']+=len(runs)
        n=sum(len(r['dll']) for r in runs)
        totals['dll']+=n
        if k in test:
            c=families[b['family']]
            c['runs']+=len(runs)
            c['total']+=n
            c['unseen']+=sum(name not in known for r in runs for name in r['dll'])
            c['outside_imports']+=sum(name not in b['imports'] for r in runs for name in r['dll'])
        stats={col:round(median(r[col] for r in runs),3) for col in ('wall_ms','cpu_ms','peak_bytes')}
        measurements.append(dict(**b,**stats,observations=n,repeats=len(runs),outputs=len({r['output'] for r in runs})))
    scores={}
    for metric in ('unseen','outside_imports'):
        rates=[x[metric]/x['total'] for x in families.values()]
        scores[metric]=dict(count=sum(x[metric] for x in families.values()),family_mean=sum(rates)/len(rates),ci95=interval(rates))
    return dict(**totals,builds=len(jobs),tools=len({b['tool'] for b in jobs.values()}),groups=len({b['family'] for b in jobs.values()}),
                held=families,scores=scores,results=measurements,known=sorted(known))

if __name__=='__main__':
    out=summary(*load(sys.argv[1]))
    out.pop('results')
    print(json.dumps(out,indent=2))
