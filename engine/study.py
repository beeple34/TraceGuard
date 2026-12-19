import json
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from statistics import median
from time import perf_counter
import pefile
from common import ROOT, digest, now, read, report, row
from detect import assess, norm
from binaries import imports

# Ground truth is specified before observation. All files are benign.
CASES = (
    ('standard', 'normal', None, None),
    ('replacement', 'normal', 4, 'plugins/feature.dll'),
    ('relocation', 'alternate', None, 'alt/feature.dll'),
    ('extension', 'extension', None, 'extra.dll'),
)


def metrics(events, key):
    counts = Counter()
    for e in events:
        positive = e[key]=='Review'
        actual = e['label']=='deviation'
        if e[key]=='Unknown':
            counts['unknown']+=1
        else:
            counts[('t' if positive==actual else 'f')+('p' if positive else 'n')]+=1
    tp,fp,tn,fn = [counts[k] for k in ('tp','fp','tn','fn')]
    return dict(tp=tp,fp=fp,tn=tn,fn=fn,unknown=counts['unknown'],
                precision=tp/(tp+fp) if tp+fp else None,recall=tp/(tp+fn) if tp+fn else None,
                false_positive_rate=fp/(fp+tn) if fp+tn else None)


def run_study(repeats=3):
    if not 1<=repeats<=20:
        raise ValueError('Choose 1–20 repeats')
    start = perf_counter()
    manifest = json.loads(read(ROOT/'build/manifest.json'))
    binary = ROOT/'build/lab'
    for name in ['probe1.exe','probe2.exe']+[f'sensor{i}.dll' for i in range(1,5)]:
        if digest(read(binary/name)) != manifest[name]:
            raise ValueError('Build identity changed. Rebuild before measuring.')
    work = ROOT/'work'
    work.mkdir(exist_ok=True)
    records, timings, inventory = [], [], {}
    profiles = {v: {norm('sensor1.dll'):{manifest['sensor1.dll']},
                    norm('plugins/feature.dll'):{manifest[f'sensor{v+1}.dll']}} for v in (1,2)}
    for v in (1,2):
        app = f'probe{v}.exe'
        with pefile.PE(data=read(binary/app),fast_load=True) as pe:
            pe.parse_data_directories(directories=[1,13])
            names = imports(pe)
        inventory[app]=names
        for test,mode,override,deviation in CASES:
            path = ('alt' if mode=='alternate' else 'plugins')+'/feature.dll'
            files = {'sensor1.dll':'sensor1.dll', path:f'sensor{override or v+1}.dll'}
            if mode=='extension':
                files['extra.dll']='sensor4.dll'
            for repeat in range(1,repeats+1):
                with tempfile.TemporaryDirectory(dir=work) as folder:
                    root = Path(folder)
                    for dest,src in {app:app,**files}.items():
                        target = root/dest
                        target.parent.mkdir(exist_ok=True)
                        shutil.copyfile(binary/src,target)
                        if digest(read(target))!=manifest[src]:
                            raise ValueError('Staged fixture mismatch')
                    utc=now()
                    before=perf_counter()
                    proc = subprocess.run([str(root/app),mode],cwd=root,capture_output=True,timeout=8,
                                          creationflags=subprocess.CREATE_NO_WINDOW,check=True)
                    duration=round(1000*(perf_counter()-before),3)
                    lines = proc.stdout.decode('utf-8').splitlines()
                    version,pid=map(int,lines[0].split('\t'))
                    if version!=v or sorted(lines[1:])!=sorted(files):
                        raise RuntimeError('Incomplete module snapshot. No score calculated.')
                    timings.append(duration)
                    for module in lines[1:]:
                        sha=digest(read(root/module))
                        if sha!=manifest[files[module]]:
                            raise ValueError('Module changed after execution')
                        result,reason=assess(profiles[v],module,sha)
                        records.append(dict(application=app,application_sha256=manifest[app],case=test,repeat=repeat,
                            captured_utc=utc,pid=pid,elapsed_ms=duration,module=module,sha256=sha,
                            label='deviation' if module==deviation else 'expected',
                            static_imports='Match' if Path(module).name.lower() in names else 'Review',
                            frozen_v1=assess(profiles[1],module,sha)[0],versioned=result,reason=reason))
    scores={name:metrics(records,name) for name in ('static_imports','frozen_v1','versioned')}
    rows=[row(e['versioned'],e['module'],e['application']+' / '+e['case']+' / '+str(e['repeat']),e) for e in records]
    return report('Study','DLL load deviations',f"{len(timings)} launches · {len(rows)} module observations · benign fixtures only",rows,
                  source='Own-process snapshot, project DLLs only',samples=len(timings),repeats=repeats,
                  app_imports=inventory,manifest=manifest,scores=scores,median_launch_ms=round(median(timings),3),
                  wall_ms=round(1000*(perf_counter()-start),2),
                  limitation='Repeated controlled cases, two hosts, four harmless DLL builds. No estimate of real-world malware detection.')
