"""Create a shareable study dataset or verify it without TraceGuard installed."""
import argparse
import collections
import csv
import hashlib
import json
from pathlib import Path
import statistics

FIELDS = 'application application_sha256 case repeat elapsed_ms module sha256 label static_imports frozen_v1 versioned'.split()
METHODS = FIELDS[-3:]
ROOT = Path(__file__).resolve().parents[1]


def verify(folder):
    meta=json.loads((folder/'manifest.json').read_text('utf-8'))
    csv_path=folder/'observations.csv'
    if hashlib.sha256(csv_path.read_bytes()).hexdigest()!=meta['csv_sha256']:
        raise ValueError('Dataset checksum mismatch')
    with csv_path.open(encoding='utf-8',newline='') as stream:
        rows=list(csv.DictReader(stream))
    launches=collections.defaultdict(list)
    totals={method:collections.Counter() for method in METHODS}
    ids=meta['builds']
    if len(set(ids.values()))!=6:
        raise ValueError('Expected six distinct native artifact hashes')
    for r in rows:
        app,case,repeat=r['application'],r['case'],int(r['repeat'])
        module=r['module']
        expected='expected' if module=='sensor1.dll' or (module=='plugins/feature.dll' and case in ('standard','extension')) else 'deviation'
        if r['label']!=expected or r['application_sha256']!=ids[app]:
            raise ValueError('Incorrect label or build hash')
        launches[app,case,repeat].append(r)
        for method in METHODS:
            state=r[method]
            if state not in ('Match','Review'):
                raise ValueError('Unscored observation')
            totals[method][{('Review','deviation'):'tp',('Review','expected'):'fp',
                            ('Match','expected'):'tn',('Match','deviation'):'fn'}[state,expected]]+=1
    times=[]
    for app in ('probe1.exe','probe2.exe'):
        for case in ('standard','replacement','relocation','extension'):
            for rep in range(1,meta['repeats']+1):
                group=launches[app,case,rep]
                feature='alt/feature.dll' if case=='relocation' else 'plugins/feature.dll'
                sensor='sensor4.dll' if case=='replacement' else ('sensor2.dll' if app=='probe1.exe' else 'sensor3.dll')
                required={'sensor1.dll':ids['sensor1.dll'],feature:ids[sensor]}
                if case=='extension':
                    required['extra.dll']=ids['sensor4.dll']
                if len(group)!=len(required) or {r['module']:r['sha256'] for r in group}!=required:
                    raise ValueError('Missing or inconsistent case data')
                times.append(float(group[0]['elapsed_ms']))
    if len(launches)!=len(times):
        raise ValueError('Unexpected trial')
    for method,counts in totals.items():
        score=meta['scores'][method]
        if any(counts[k]!=score[k] for k in ('tp','fp','tn','fn')):
            raise ValueError(f'Confusion matrix mismatch for {method}')
        print(method,dict(counts))
    print(f'{len(launches)} launches, {len(rows)} rows, median {statistics.median(times):.3f} ms')


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--report',type=Path)
    parser.add_argument('--folder',type=Path,default=ROOT/'research')
    args=parser.parse_args()
    folder=args.folder
    if args.report:
        doc=json.loads(args.report.read_text('utf-8-sig'))
        if doc['kind']!='Study':
            raise ValueError('Only controlled study reports are supported')
        evidence=doc['evidence']
        folder.mkdir(exist_ok=True,parents=True)
        csv_path=folder/'observations.csv'
        with csv_path.open('x',encoding='utf-8',newline='') as stream:
            writer=csv.DictWriter(stream,fieldnames=FIELDS,lineterminator='\n')
            writer.writeheader()
            for item in doc['rows']:
                writer.writerow({k:item['detail'][k] for k in FIELDS})
        meta=dict(builds=evidence['manifest'],scores=evidence['scores'],repeats=evidence['repeats'],
                  imports=evidence['app_imports'],source=evidence['source'],wall_ms=evidence['wall_ms'],
                  csv_sha256=hashlib.sha256(csv_path.read_bytes()).hexdigest())
        with (folder/'manifest.json').open('x',encoding='utf-8') as stream:
            json.dump(meta,stream,indent=2)
    verify(folder)


if __name__=='__main__':
    main()
