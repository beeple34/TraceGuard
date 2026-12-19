from pathlib import Path
import json
import struct
import tempfile
import subprocess
import unittest
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from traceguard import dispatch
from detect import assess, xml_events, norm, load_log
from study import metrics
from binaries import crash, inspect


class Tests(unittest.TestCase):
    def setUp(self):
        (ROOT/'work').mkdir(exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(dir=ROOT/'work')
        self.folder=Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def call(self,op,**kw):
        return dispatch(dict(op=op,**kw),self.folder,self.folder/'published')

    def test_reference(self):
        doc=self.call('demo')
        self.assertEqual([x['status'] for x in doc['rows']],['Match','Review','Review','Unknown'])
        self.assertIn('Synthetic',doc['evidence']['source'])

    def test_normalization_and_missing_evidence(self):
        allowed={norm(r'C:\Lab\file.dll'):{'a'*64}}
        self.assertEqual(assess(allowed,'c:/LAB/file.dll','a'*64)[0],'Match')
        self.assertEqual(assess(allowed,'c:/LAB/file.dll',None)[0],'Unknown')
        self.assertEqual(assess({},'c:/LAB/file.dll','a'*64)[0],'Unknown')
        self.assertEqual(assess(allowed,'c:/Other/file.dll','a'*64)[0],'Review')

    def test_isolate_machines(self):
        baseline=ROOT/'fixtures/reference.xml'
        other=self.folder/'other.xml'
        other.write_text(baseline.read_text('utf-8').replace('>LAB<','>LAB-2<'),encoding='utf-8')
        doc=self.call('logs',files=[baseline,other])
        self.assertEqual(doc['rows'][0]['status'],'Unknown')

    def test_utf16_and_provider(self):
        data=(ROOT/'fixtures/reference.xml').read_text('utf-8')
        self.assertEqual(xml_events(data.encode('utf-16'))[0]['sha256'],'a'*64)
        with self.assertRaises(ValueError):
            xml_events(data.replace('Microsoft-Windows-Sysmon','Other').encode())

    def test_evtx_reader_empty_filter(self):
        target=self.folder/'empty.evtx'
        subprocess.run(['wevtutil.exe','epl','Application',str(target),
                        "/q:*[System[Provider[@Name='TraceGuard.Test.Empty.Corpus'] and EventID=7]]"],
                       check=True,timeout=15)
        with self.assertRaisesRegex(ValueError,'No Sysmon Event ID 7 records'):
            load_log(target)

    def test_reject_ambiguous_evidence(self):
        data=(ROOT/'fixtures/reference.xml').read_text('utf-8')
        for bad in (data.replace('</EventData>','<Data Name="Image">x</Data></EventData>'),
                    '<!DOCTYPE Event>'+data, data.replace('SHA256=', 'SHA256='+'a'*64+',SHA256=')):
            with self.assertRaises(ValueError):
                xml_events(bad.encode())

    def test_persistence_export_and_escape(self):
        doc=self.call('demo')
        item=doc['id']
        note='Пример </pre><script>alert(1)</script>'
        self.call('note',id=item,body=note)
        self.assertEqual(self.call('open',id=item)['notes'][0]['body'],note)
        directory=Path(self.call('export',id=item)['directory'])
        self.assertTrue((directory/'report.md').exists())
        self.assertNotIn('<script>',(directory/'report.html').read_text('utf-8'))
        self.assertEqual(json.loads((directory/'report.json').read_text('utf-8'))['notes'][0]['body'],note)

    def test_no_score_when_no_predictions(self):
        m=metrics([{'label':'deviation','policy':'Unknown'}],'policy')
        self.assertEqual(m['unknown'],1)
        self.assertIsNone(m['precision'])
        self.assertIsNone(m['recall'])

    def test_boundary_inputs(self):
        path=self.folder/'bad.dmp'
        path.write_bytes(struct.pack('<4sIII',b'MDMP',0xA793,1,16)+struct.pack('<III',6,168,0xffffffff))
        with self.assertRaises(ValueError):
            crash(path)
        path=path.with_suffix('.json')
        path.write_bytes(b'{"crash":{"frames":[]}}')
        with self.assertRaises(ValueError):
            crash(path)

    def test_dump_exception_address(self):
        path=self.folder/'sample.dmp'
        raw=bytearray(512)
        struct.pack_into('<4sIII',raw,0,b'MDMP',0xA793,2,32)
        struct.pack_into('<IIIIII',raw,32,4,112,64,6,168,200)
        struct.pack_into('<IQIIII',raw,64,1,0x140000000,0x4000,0,0,400)
        struct.pack_into('<I4xI12xQ',raw,200,9,0xC0000005,0x140001234)
        name='app.exe'.encode('utf-16-le')
        struct.pack_into('<I',raw,400,len(name))
        raw[404:404+len(name)]=name
        path.write_bytes(raw)
        self.assertEqual(crash(path)['evidence']['location'],dict(module='app.exe',rva='0x1234'))

    def test_import_metadata(self):
        host=inspect(ROOT/'build/lab/probe1.exe')
        plugin=inspect(ROOT/'build/lab/sensor1.dll')
        self.assertIn('sensor1.dll',host['imports'])
        self.assertNotIn('feature.dll',host['imports'])
        self.assertIn('SensorVersion',[x['name'] for x in plugin['exports']])
        self.assertEqual(plugin['authenticode']['status'],'NotSigned')

    def test_measured_study(self):
        doc=self.call('study',repeats=1)
        self.assertEqual(doc['evidence']['samples'],8)
        self.assertEqual(len(doc['rows']),18)
        self.assertEqual(sum(r['detail']['label']=='deviation' for r in doc['rows']),6)
        self.assertTrue(all(r['detail']['pid']>0 for r in doc['rows']))
        s=doc['evidence']['scores']
        self.assertEqual([s[k]['fp'] for k in ('static_imports','frozen_v1','versioned')],[4,2,0])
        self.assertEqual(s['versioned']['tp'],6)
        self.assertEqual(s['versioned']['fn'],0)
        self.assertTrue(all(r['detail']['application_sha256']==doc['evidence']['manifest'][r['detail']['application']] for r in doc['rows']))
