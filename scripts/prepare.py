import hashlib
import importlib.metadata
import json
from pathlib import Path
import shutil

root = Path(__file__).resolve().parents[1]
dist = importlib.metadata.distribution('pefile')
if dist.version != '2024.8.26':
    raise SystemExit('Install the pinned dependency from requirements.txt')
vendor = root / 'build/vendor'
vendor.mkdir(exist_ok=True, parents=True)
for entry in dist.files:
    if str(entry) == 'pefile.py' or (str(entry).startswith('ordlookup/') and entry.suffix == '.py') or entry.name == 'LICENSE':
        dest = vendor / ('LICENSE.pefile' if entry.name == 'LICENSE' else entry)
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(dist.locate_file(entry), dest)
artifacts = [f'probe{i}.exe' for i in (1, 2)] + [f'sensor{i}.dll' for i in range(1, 5)]
digests = {name: hashlib.sha256((root / 'build/lab' / name).read_bytes()).hexdigest() for name in artifacts}
(root / 'build/manifest.json').write_text(json.dumps(digests, indent=2), encoding='utf-8')
import xml.etree.ElementTree as ET
compiler=(root/'build/compiler.txt').read_text('utf8')
records={}
for name in artifacts+['fixture.exe','trace_fixture.exe']:
    sha=hashlib.sha256((root/'build/lab'/name).read_bytes()).hexdigest()
    xml=ET.parse(root/'build'/(Path(name).stem+'.vcxproj'))
    group=next(el for el in xml.findall('{*}ItemDefinitionGroup') if 'Release|x64' in el.get('Condition','') and 'RelWith' not in el.get('Condition',''))
    settings={el.tag.split('}')[-1]:el.text for el in group.find('{*}ClCompile')
              if el.tag.split('}')[-1] in ('DebugInformationFormat','LanguageStandard','Optimization','RuntimeLibrary','RuntimeTypeInfo','WarningLevel','TreatWarningAsError')}
    records[sha]=dict(compiler=compiler,settings=settings,artifact=name,source='SHA-256 · local CMake Release x64 manifest')
(root/'build/toolchains.json').write_text(json.dumps(records,indent=2),encoding='utf8')
print('Recorded', len(digests), 'native SHA-256 digests. Local pefile', dist.version)
