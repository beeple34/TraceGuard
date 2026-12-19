
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'sdk'))
import traceguard as tg
import forensics as dump, lab, notebook, fleetstats, addons, worker, inspectors
from common import digest

class Professional(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pe=inspectors.scan(ROOT/'build/lab/fixture.exe')
        cls.crash=dump.sample()

    def test_compiler_identity(self):
        c=self.pe['evidence']['toolchain']
        self.assertTrue(c['compiler'].startswith('MSVC '))
        self.assertEqual(c['settings']['LanguageStandard'],'stdcpp20')
        self.assertEqual(c['settings']['Optimization'],'Disabled')

    def test_pdb_identity(self):
        debug=self.pe['evidence']['pdb'][0]
        self.assertEqual(debug['name'],'fixture.pdb')
        self.assertGreater(debug['age'],0)

    def test_rtti(self):
        t=next(t for t in self.pe['evidence']['rtti'] if 'TrainingRoom' in t['type'])
        b=(ROOT/'build/lab/fixture.exe').read_bytes()
        self.assertTrue(b[int(t['file_offset'],16):].startswith(t['type'].encode()))

    def test_structure(self):
        pe=dict(self.pe,id='1')
        self.assertTrue(all(x['detail']['score']==1 for x in lab.similarity(pe,pe)['rows']))

    def test_stack(self):
        if not dump.CDB.exists():self.skipTest('Debugging Tools missing')
        f=next(r for r in self.crash['evidence']['frames'] if 'RenderFrame' in r['symbol'])
        self.assertTrue(f['source'].endswith('fixture.cpp'))
        line=(ROOT/'native/fixture.cpp').read_text().splitlines()[f['line']-1]
        self.assertTrue('RaiseException' in line or 'frame' in line)

    def test_dump_map(self):
        e=self.crash['evidence']
        self.assertEqual(e['exception'],'0xe0424744')
        self.assertIn('rip',e['registers'])
        self.assertTrue({'Region','Thread','Event'}<={x['status'] for x in self.crash['rows']})
        self.assertEqual(e['events'][-1],'RenderFrame entered')

    def test_truncated_context(self):
        with self.assertRaises(ValueError):dump.context(b'x',1,256)

    def test_group(self):
        a,b=[dict(self.crash,id=k,evidence=dict(self.crash['evidence'],build=k)) for k in ('v1','v2')]
        self.assertEqual(dump.cohort([a,b])['rows'][0]['detail']['counts'],{'v1':1,'v2':1})
        b['evidence']['exception']='other'
        self.assertEqual(sum(r['status']=='New' for r in dump.cohort([a,b])['rows']),1)

    def test_regression(self):
        def sample(build,n):return dict(self.crash,id=str(n),evidence=dict(self.crash['evidence'],build=build,sha256=str(n)))
        cases=[sample('a',0)]+[sample('b',n) for n in range(1,31)]
        sides=[dict(build=k,launches=100) for k in ('a','b')]
        self.assertEqual(dump.regression(cases,sides)['rows'][0]['status'],'Review')
        with self.assertRaises(ValueError):dump.regression(cases+[cases[0]],sides)
        with self.assertRaises(ValueError):dump.wilson(3,2)
        with self.assertRaises(ValueError):dump.wilson(0,0)

    def test_event_xml(self):
        r=lab.eventlog(ROOT/'fixtures/timeline.xml')
        self.assertEqual(len(r['rows']),6)
        self.assertTrue(any(x['detail']['module'] for x in r['rows']))

    def test_private_etl(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            file=Path(tmp)/'demo.etl'
            subprocess.run([str(ROOT/'build/lab/trace_fixture.exe'),str(file)],check=True,timeout=12,capture_output=True)
            out=lab.eventlog(file)
            self.assertTrue(any(x['detail']['fields'].get('Frame','').strip()=='7' for x in out['rows']))
            self.assertTrue(any(x['detail']['task']=='SceneReady' for x in out['rows']))

    def test_empty_event_log(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            p=Path(tmp)/'empty.evtx'
            subprocess.run(['wevtutil.exe','epl','Application',str(p),"/q:*[System[Provider[@Name='TraceGuard.Test.Empty.Corpus'] and EventID=7]]"],check=True)
            with self.assertRaises((ValueError,RuntimeError)):lab.eventlog(p)

    def test_notes(self):
        text=r"""~~~math
F=\frac{a}{b^2}
~~~

~~~chart
Example | 1
~~~

|A|B|
|---|---|
|1|2|
"""
        out=notebook.render(text)
        for tag in ('<mfrac>','<msup>','<table>','width:100'):self.assertIn(tag,out)
        self.assertNotIn('<script>',notebook.render('<script>x</script>'))

    def test_invalid_formula(self):
        with self.assertRaises(ValueError):notebook.formula(r'\frac{x}')

    def test_capability(self):
        x=addons.installed()[0]
        with self.assertRaises(ValueError):addons.execute(self.pe,dict(plugin=x['id'],approved='0'*64))
        self.assertTrue(addons.execute(dict(self.pe,id='1'),dict(plugin=x['id'],approved=x['sha']))['rows'])

    def test_expression(self):
        for text in ['report.items()', 'report.__class__','open("x")','[1]*3','[{"name":"x"}]']:
            with self.assertRaises(ValueError):worker.run(text,{})

    def test_search_and_confidence(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            def call(a,**kw):return tg.dispatch(dict(op='studio',action=a,**kw),Path(tmp),Path(tmp)/'out')
            call('state')
            x=dict(kind='Note',title='test',body='Контроль',links=[],status='Observed',references='Article',confidence=98)
            call('save',**x)
            self.assertEqual(len(call('search',query='контроль')['matches']),1)
            with self.assertRaises(ValueError):call('save',**dict(x,confidence=101))
            self.assertIn('Article',Path(call('paper')['file']).read_text('utf8'))

    def test_interval(self):
        self.assertEqual(fleetstats.interval([0.25]*8),[0.25,0.25])

    def test_split_rejected(self):
        with self.assertRaisesRegex(ValueError,'leakage'):
            fleetstats.summary({'a':dict(family='x',split='held-out'),'b':dict(family='x',split='calibration')},{})

class PackageSeries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jobs,cls.data=fleetstats.load(ROOT/'research/fleet.jsonl')
        cls.lock=json.loads((ROOT/'scripts/fleet.lock.json').read_text())

def package_checks(family):
    def group(self):
        jobs=[(k,v) for k,v in self.jobs.items() if v['family']==family]
        self.assertTrue(jobs)
        return jobs
    def identities(self):
        for k,b in group(self):
            self.assertRegex(k,'^[0-9a-f]{64}$')
            self.assertIn(b['package'],self.lock)
            self.assertTrue(b['package'].startswith(family+'-'))
    def measurements(self):
        for k,b in group(self):
            for r in self.data[k]:
                self.assertGreater(r['peak_bytes'],0)
                self.assertGreater(r['wall_ms'],0)
                self.assertRegex(r['output'],'^[0-9a-f]{64}$')
    def observations(self):
        for k,b in group(self):
            self.assertTrue(b['imports'])
            self.assertTrue(any(x['dll'] for x in self.data[k]))
            for r in self.data[k]:
                self.assertTrue(all(n.endswith('.dll') and '/' not in n and '\\' not in n for n in r['dll']))
    def holdout(self):
        expected=family in {'diffutils','xz','dos2unix','findutils','ninja','sed','tar','grep'}
        self.assertEqual({b['split'] for _,b in group(self)},{'held-out' if expected else 'calibration'})
    for test in (identities,measurements,observations,holdout):
        setattr(PackageSeries,'test_'+family+'_'+test.__name__,test)

for family in 'binutils coreutils diffutils dos2unix ed findutils gperf grep gzip m4 make ninja patch sed tar tree xz'.split():
    package_checks(family)
