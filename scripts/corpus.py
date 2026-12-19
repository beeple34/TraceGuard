"""Reproduce the two-package study. Only the fixed, signed command list can run."""
from pathlib import Path
import base64, json, re, subprocess, sys, os, tarfile, hashlib, time, argparse, csv
from concurrent.futures import ThreadPoolExecutor
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'build/analysis'),str(ROOT/'scripts')]
import packages, zstandard, psutil, pefile

names='base32 base64 basenc b2sum cat cksum cut expand fmt fold head md5sum nl numfmt od paste pr ptx sha1sum sha224sum sha256sum sha384sum sha512sum sum tac tail tr tsort unexpand uniq wc'.split()
extra={'basenc':['--base64'],'cut':['-c','1-3'],'tr':['a','A']}
root=packages.folder
lock=json.loads((ROOT/'scripts/packages.lock.json').read_text())
digest=lambda b:hashlib.sha256(b).hexdigest()

def members(p):
    with tarfile.open(fileobj=zstandard.open(p),mode='r|') as t:
        for m in t:
            if m.isfile() and m.size<12000000 and m.name.startswith(('usr/bin/','usr/share/pacman/keyrings/')):
                yield m.name.split('/')[-1],t.extractfile(m).read()

def verify_packages(lock):
    files=[n for n in lock if 'keyring' not in n]
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(packages.get,[*lock,*(n+'.sig' for n in files)]))
    for n,h in lock.items():
        if digest((root/n).read_bytes())!=h:
            raise ValueError('Package hash mismatch '+n)
    armor=dict(members(root/next(n for n in lock if 'keyring' in n)))['msys2.gpg']
    blocks=re.findall(rb'-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----',armor,re.S)
    ring=b''.join(base64.b64decode(b''.join(x for x in b.splitlines() if x and b':' not in x and not x.startswith(b'='))) for b in blocks)
    (root/'verified.gpg').write_bytes(ring)
    for n in files:
        proc=subprocess.run([r'C:\Program Files\Git\usr\bin\gpgv.exe','--keyring','./verified.gpg',n+'.sig',n],cwd=root,capture_output=True,timeout=30)
        if proc.returncode:
            raise RuntimeError(proc.stderr.decode(errors='replace'))
        print('Signature verified',n)
    return files

def prepare():
    files=verify_packages(lock)
    wanted={x+'.exe' for x in names}|{'msys-iconv-2.dll','msys-intl-8.dll','msys-gmp-10.dll','msys-2.0.dll'}
    paths={}
    for v in (1,2):
        (root/str(v)/'tmp').mkdir(exist_ok=True,parents=True)
        folder=root/str(v)/'usr/bin'
        folder.mkdir(parents=True,exist_ok=True)
        for n in files:
            if n.startswith(('coreutils-9','libiconv-1.19') if v==1 else ('coreutils-8','libiconv-1.18')):
                continue
            for name,data in members(root/n):
                if name in wanted:
                    path=folder/name
                    if not path.exists() or digest(path.read_bytes())!=digest(data):
                        path.write_bytes(data)
                    paths[path]=digest(data)
        missing=wanted-{p.name for p in paths if p.parent==folder}
        if missing: raise ValueError(missing)
        if set(folder.glob('*.dll'))-{p for p in paths if p.parent==folder}: raise ValueError('Unexpected DLL')
    return paths

def measure(v,name,i):
    folder=root/str(v)/'usr/bin'
    path=folder/(name+'.exe')
    if digest(path.read_bytes())!=identities[path]:raise ValueError(name)
    env=dict(os.environ,PATH=str(folder)+os.pathsep+str(Path(os.environ['SystemRoot'])/'System32'),LC_ALL='C',
             TEMP=str(root),TMP=str(root),TMPDIR='/tmp')
    start=time.perf_counter()
    with subprocess.Popen([str(path),*extra.get(name,[])],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          env=env,cwd=folder,creationflags=subprocess.CREATE_NO_WINDOW) as child:
        try:
            target=psutil.Process(child.pid)
            found={}
            deadline=start+10
            while time.perf_counter()<deadline and child.poll() is None:
                for m in target.memory_maps(grouped=True):
                    p=Path(m.path)
                    if p.parent==folder and p.suffix.lower()=='.dll' and p in identities:
                        found[p.name.lower()]=identities[p]
                if 'msys-2.0.dll' in found and 'msys-intl-8.dll' in found and 'msys-iconv-2.dll' in found:break
                time.sleep(.015)
            out,err=child.communicate(b'1 2\n2 3\n',timeout=10)
        finally:
            if child.poll() is None:child.kill()
    if child.returncode or len(found)<3: raise RuntimeError((name,v,child.returncode,found,err[:200]))
    return dict(tool=name,release=v,repeat=i,split='calibration' if i<=2 else 'evaluation',
                exe_sha256=identities[path],exit_code=child.returncode,elapsed_ms=round((time.perf_counter()-start)*1000,3),
                modules=found,output_sha256=digest(out))

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--pilot',action='store_true')
    parser.add_argument('--target',type=Path,default=ROOT/'work/series.jsonl')
    args=parser.parse_args()
    if args.target.exists() or args.target.with_suffix('.imports.json').exists():
        raise FileExistsError('Choose a fresh output name')
    identities=prepare()
    timings=time.perf_counter()
    metadata={identities[p]:[d.dll.decode().lower() for d in pefile.PE(data=p.read_bytes()).DIRECTORY_ENTRY_IMPORT]
              for p in identities if p.suffix=='.exe'}
    args.target.with_suffix('.imports.json').write_text(json.dumps(metadata,indent=2))
    with args.target.open('x',encoding='utf-8') as f, ThreadPoolExecutor(3) as pool:
        for i in range(1,2 if args.pilot else 18):
            futures=[pool.submit(measure,v,n,i) for v in (1,2) for n in names]
            for task in futures:
                record=task.result()
                f.write(json.dumps(record,sort_keys=True)+'\n')
                f.flush()
            print(i,2*i*len(names),'launches',round(time.perf_counter()-timings,1),'sec',flush=True)
