from pathlib import Path
import hashlib
import zipfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'dist'
OUT.mkdir(exist_ok=True)
from importlib.metadata import distributions

common=['README.md','RESEARCH.md','SECURITY.md','RELEASE.md','traceguard.py','analysis.lock',
        'LICENSE','docs/overview.png','docs/sysmon.png',
        'scripts/research.py','scripts/verify_series.py','scripts/packages.lock.json',
        'research/manifest.json','research/observations.csv','research/series.jsonl','research/series.imports.json',
        'research/UPDATE-DRIFT.md','research/FALSE-POSITIVES.md',
        'fixtures/reference.xml','fixtures/observed.xml','fixtures/timeline.xml',
        'desktop/ui/design.js','desktop/ui/app.js','desktop/ui/index.html','desktop/ui/style.css']
common+=['engine/'+name+'.py' for name in 'binaries common detect evaluate inspectors rules studio study workspace'.split()]
common+=['desktop/ui/pro.js','desktop/ui/pro.css','sdk/worker.py','sdk/README.md','plugins/overview/manifest.json',
         'plugins/overview/plugin.py','scripts/fleet.lock.json','scripts/verify_fleet.py','research/fleet.jsonl',
         'research/fleet.sha256','STUDIO.md','research/FAMILIES.md','research/TIMING.md','research/OUTPUTS.md',
         'research/CRASH.md','research/ETW.md']
common+=['engine/'+name+'.py' for name in ('forensics','lab','notebook','fleetstats','addons')]
source=common+['scripts/studio-icon.ps1','.gitignore','.gitattributes','CMakeLists.txt','build.ps1','native/probe.cpp','native/sensor.cpp','desktop/Shell.cs',
               'desktop/Shell.xaml','desktop/Studio.cs','requirements.txt','tests/test_traceguard.py','tests/test_studio.py']
source+=['scripts/fleet.py','native/fixture.cpp','native/trace_fixture.cpp','tests/test_pro.py']
source+=['scripts/'+n+'.py' for n in 'prepare package corpus packages dependencies get_webview'.split()]
windows=common+['build/toolchains.json','build/lab/fixture.exe','build/lab/fixture.pdb','build/lab/trace_fixture.exe','TraceGuard.exe','TraceGuard.Classic.exe','build/manifest.json','WebView2Loader.dll',
                'WebView2-LICENSE.txt','WebView2-NOTICE.txt','Microsoft.Web.WebView2.Core.dll','Microsoft.Web.WebView2.Wpf.dll',
                'build/vendor/LICENSE.pefile','build/vendor/pefile.py']
windows+=[f'build/lab/probe{i}.exe' for i in (1,2)]+[f'build/lab/sensor{i}.dll' for i in (1,2,3,4)]
windows+=['build/vendor/ordlookup/'+name+'.py' for name in ('__init__','oleaut32','ws2_32','wsock32')]
deps=ROOT/'build/analysis'
pinned=set((ROOT/'analysis.lock').read_text().lower().splitlines())
runtime=set()
for package in distributions(path=[str(deps)]):
    key=package.name.lower()+'=='+package.version
    if key not in pinned:continue
    pinned.remove(key)
    for entry in package.files:
        if entry.parts[0]=='bin' or '__pycache__' in entry.parts or entry.suffix=='.pyc':continue
        path=(deps/entry).resolve()
        if not path.is_relative_to(deps):raise ValueError(entry)
        runtime.add(path.relative_to(ROOT).as_posix())
if pinned:raise ValueError(pinned)
windows+=sorted(runtime)
hashes=[]
for variant,files in [('source',source),('win-x64',windows)]:
    path=OUT/f'TraceGuard-3.1-{variant}.zip'
    with zipfile.ZipFile(path,'w',compression=zipfile.ZIP_DEFLATED) as archive:
        for name in files:
            archive.write(ROOT/name,'TraceGuard/'+name)
    with zipfile.ZipFile(path) as archive:
        if archive.testzip() is not None:
            raise RuntimeError('Archive CRC failed')
    hashes.append(hashlib.sha256(path.read_bytes()).hexdigest()+'  '+path.name)
    print(path.name,len(files),'files',path.stat().st_size,'bytes')
(OUT/'SHA256SUMS-3.1.txt').write_text('\n'.join(hashes)+'\n',encoding='ascii')
