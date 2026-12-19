"""Independent check of the reduced release series with the Python standard library."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
folder=ROOT/'research'
def checked(name,sha):
    data=(folder/name).read_bytes()
    if hashlib.sha256(data).hexdigest()!=sha:
        raise ValueError('Published dataset changed: '+name)
    return data

def verify():
    events=list(map(json.loads,checked('series.jsonl','92648c93113621875c46e172166f56bc80dacbf47b6bff0fc65b38c150f5cc74').splitlines()))
    imports=json.loads(checked('series.imports.json','3844caf0fcebe662f4df1e3d046d41b36fc3da4cf00c4857950ada944bdd15d2'))
    tools=sorted({e['tool'] for e in events})
    if len(tools)!=31 or len(imports)!=62 or len(events)!=1054: raise ValueError('Series size mismatch')
    scores=Counter()
    for tool in tools:
        for version in [1,2]:
            group=sorted([e for e in events if (e['tool'],e['release'])==(tool,version)],key=lambda e:e['repeat'])
            if [x['repeat'] for x in group]!=list(range(1,18)): raise ValueError(tool)
            if [x['split'] for x in group]!=['calibration']*2+['evaluation']*15:raise ValueError(tool)
            if any(x['exit_code'] or len(x['modules'])!=3 or x['exe_sha256']!=group[0]['exe_sha256'] for x in group):raise ValueError(tool)
            profile=group[0]['modules']
            if group[1]['modules']!=profile:raise ValueError('Unstable calibration '+tool)
            if version==1:first=profile
            elif {name for name in profile if profile[name]!=first.get(name)}!={'msys-iconv-2.dll'}:raise ValueError(tool)
            for x in group[2:]:
                for name,sha in x['modules'].items():
                    scores['total']+=1
                    scores['imports']+=int(name not in imports[x['exe_sha256']])
                    scores['first']+=int(first.get(name)!=sha)
                    scores['scoped']+=int(profile.get(name)!=sha)
    if scores!=dict(total=2790,imports=900,first=465,scoped=0):raise ValueError(scores)
    print('Verified 31 tools, 62 builds, 1054 launches, 124 calibration, 930 evaluation',dict(scores))

if __name__=='__main__':verify()
