import sqlite3
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import json
import os
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PS = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'


def now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def read(path, limit=128 * 1024**2):
    path = Path(path)
    if not path.is_file() or path.stat().st_size > limit:
        raise ValueError(f'Expected a file of at most {limit} bytes')
    with path.open('rb') as f:
        data = f.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError('File is empty or too large')
    return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def powershell(script, path):
    env = dict(os.environ, TG_INPUT=str(Path(path).resolve(strict=True)))
    env['PSModulePath'] = str(PS.parent / 'Modules')
    command = "$ErrorActionPreference='Stop'\n[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)\n" + script
    proc = subprocess.run([str(PS), '-NoProfile', '-NonInteractive', '-Command', command],
                          env=env, capture_output=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
    if proc.returncode:
        raise ValueError(proc.stderr.decode('utf-8', 'replace')[:500])
    return proc.stdout


def row(status, name, info, detail):
    return dict(status=status, name=name, info=info, detail=detail)


def report(kind, title, summary, rows, **evidence):
    return dict(kind=kind, title=title, summary=summary, rows=rows, evidence=evidence, created=now())


def pretty(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2)

def connect(folder):
    folder.mkdir(exist_ok=True,parents=True)
    db=sqlite3.connect(folder/'workspace.sqlite3',timeout=10)
    db.row_factory=sqlite3.Row
    db.executescript("""
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, created TEXT, kind TEXT, title TEXT, doc TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS notes(id TEXT REFERENCES reports(id), created TEXT, body TEXT NOT NULL);
    """)
    return db


