from pathlib import Path
import importlib.metadata as m
import sys,subprocess
root=Path(__file__).resolve().parents[1]
folder=root/'build/analysis'
lock=root/'analysis.lock'
def missing():
    have={d.name.lower()+'=='+d.version for d in m.distributions(path=[str(folder)])}
    return set(lock.read_text().lower().splitlines())-have
if missing():
    subprocess.run([sys.executable,'-I','-m','pip','install','--disable-pip-version-check','--no-cache-dir','--only-binary=:all:','--no-deps','--upgrade','--target',str(folder),'-r',str(lock)],check=True)
    if missing():raise RuntimeError(missing())
