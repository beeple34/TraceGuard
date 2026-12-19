import urllib.request
from pathlib import Path
import hashlib
import sys
import concurrent.futures

ROOT=Path(__file__).resolve().parents[1]
folder=ROOT/'work/msys'
folder.mkdir(exist_ok=True,parents=True)
base='https://repo.msys2.org/msys/x86_64/'
def get(name):
    file=folder/name
    if not file.exists():
        data=urllib.request.urlopen(base+name,timeout=45).read()
        file.write_bytes(data)
    print(name,file.stat().st_size,hashlib.sha256(file.read_bytes()).hexdigest(),flush=True)
if __name__=='__main__':
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        list(pool.map(get,[name+'-x86_64.pkg.tar.zst'+s for name in sys.argv[1:] for s in ('','.sig')]))
