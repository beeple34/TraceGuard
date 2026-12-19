"""Fixed --version workloads only. Never runs inputs selected in Studio."""
import sys, json, os, time, subprocess, ctypes, argparse, tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from corpus import members,verify_packages,lock,root,digest,psutil,pefile

TOOLS=set("""arch b2sum base32 base64 basename basenc cat chcon chgrp chmod chown chroot cksum comm cp csplit cut date df dir dircolors dirname du expand expr factor fmt fold groups head hostid hostname id install join link ln logname ls md5sum mkdir mkfifo mknod mktemp mv nice nl nohup nproc numfmt od paste pathchk pinky pr ptx pwd readlink realpath rmdir seq sha1sum sha224sum sha256sum sha384sum sha512sum shuf sleep sort split stat stdbuf stty sum tac tail tee timeout touch tr true truncate tsort tty uname unexpand uniq unlink users vdir wc who whoami yes
addr2line ar as c++filt dlltool elfedit gprof ld.bfd nm objcopy objdump ranlib readelf size strings strip windmc windres
cmp diff diff3 sdiff ed find locate xargs gperf grep gzip m4 make patch sed tar tree lzmadec lzmainfo xz xzdec dos2unix unix2dos ninja""".split())
HELD={'diffutils','xz','dos2unix','findutils','ninja','sed','tar','grep'}

def prepare(work):
    pinned=json.loads((ROOT/'scripts/fleet.lock.json').read_text())
    verify_packages({**pinned,**{k:v for k,v in lock.items() if 'keyring' in k}})
    libs={}
    commands=[]
    seen=set()
    for package in pinned:
        for name,data in members(root/package):
            if name.endswith('.dll') and Path(name).name==name:
                libs[name]=data
            elif name.endswith('.exe') and name[:-4] in TOOLS and digest(data) not in seen:
                seen.add(digest(data))
                commands.append((package,name,data))
    targets=[]
    checked=set()
    for pkg,name,data in commands:
        folder=work/pkg.split('-x86')[0]/'usr/bin'
        if not folder.exists():
            folder.mkdir(parents=True)
            for lib,blob in libs.items():(folder/lib).write_bytes(blob)
        if folder not in checked and {f.name for f in folder.glob('*.dll')}!=set(libs):raise ValueError('Unexpected library')
        if folder not in checked and any((folder/lib).read_bytes()!=blob for lib,blob in libs.items()):raise ValueError('Library mismatch')
        checked.add(folder)
        path=folder/name
        if not path.exists():path.write_bytes(data)
        family=pkg.split('-')[0]
        with pefile.PE(data=data,fast_load=True) as pe:
            pe.parse_data_directories(directories=[1])
            imports=sorted({d.dll.decode().lower() for d in pe.DIRECTORY_ENTRY_IMPORT})
        targets.append((path,dict(tool=path.stem,family=family,package=pkg,exe=digest(data),imports=imports,
                                  split='held-out' if family in HELD else 'calibration')))
    return targets

def run(job):
    path,meta=job
    f=path.parent
    env=dict(SystemRoot=os.environ['SystemRoot'],PATH=str(f)+os.pathsep+os.environ['SystemRoot']+'\\System32',LC_ALL='C',
             TEMP=str(f),TMP=str(f),HOME=str(f))
    if digest(path.read_bytes())!=meta['exe']:raise ValueError(path.name)
    start=time.perf_counter()
    mods=set()
    with subprocess.Popen([str(path),'--version'],cwd=f,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,creationflags=subprocess.CREATE_NO_WINDOW) as child:
        try:
            try:
                p=psutil.Process(child.pid)
                for _ in range(350):
                    if child.poll() is not None:break
                    mapping=p.memory_maps()
                    mods.update(Path(m.path).name.lower() for m in mapping if m.path.lower().endswith('.dll') and
                                Path(m.path).parent in (f,Path(env['SystemRoot'])/'System32'))
                    if 'msys-2.0.dll' in mods and len(mods)>=6:break
                    time.sleep(.004)
            except (OSError,psutil.Error):pass
            out,err=child.communicate(timeout=10)
            usage=(ctypes.c_ulonglong*4)()
            handle=ctypes.c_void_p(int(child._handle))
            if not ctypes.windll.kernel32.GetProcessTimes(handle,*(ctypes.byref(usage,i*8) for i in range(4))):raise ctypes.WinError()
            counters=(ctypes.c_size_t*10)()
            if not ctypes.windll.psapi.GetProcessMemoryInfo(handle,ctypes.byref(counters),ctypes.sizeof(counters)):raise ctypes.WinError()
            return dict(exe=meta['exe'],exit=child.returncode,output=digest(out),wall_ms=round((time.perf_counter()-start)*1000,3),
                        cpu_ms=round((usage[2]+usage[3])/10000,4),peak_bytes=counters[1],dll=sorted(mods))
        finally:
            if child.poll() is None:child.kill()

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('target',type=Path)
    parser.add_argument('--rounds',type=int,default=24)
    a=parser.parse_args()
    if not 1<=a.rounds<=100:raise ValueError('1..100')
    ctypes.windll.kernel32.SetErrorMode(0x8001)
    with tempfile.TemporaryDirectory(dir=root) as work,ThreadPoolExecutor(5) as pool,a.target.open('x') as stream:
        targets=prepare(Path(work))
        print(len(targets),'distinct builds',flush=True)
        stream.write(json.dumps(dict(builds=[m for _,m in targets]))+'\n')
        for i in range(a.rounds):
            rows=list(pool.map(run,targets))
            for r in rows:stream.write(json.dumps(dict(r,repeat=i+1))+'\n')
            stream.flush()
            print(i+1,len(rows),sum(r['exit']==0 for r in rows),sum(len(r['dll']) for r in rows),flush=True)
