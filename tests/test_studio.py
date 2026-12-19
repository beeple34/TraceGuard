import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import traceguard
import inspectors, rules
from common import digest

class Studio(unittest.TestCase):
    def setUp(self):
        (ROOT/'work').mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=ROOT/'work')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def call(self,action,**kw):
        return traceguard.dispatch(dict(op='studio',action=action,**kw),self.root,self.root/'out')

    def test_project_revision_export_and_restore(self):
        t=self.call('timeline')
        pic=ROOT/'fixtures/reference.xml'
        first=self.call('save',title='Тест',kind='Note',body='**v1**',links=[t['id']],status='Observed',files=[str(pic)])
        second=self.call('save',**dict(first,body='v2'))
        self.assertEqual(second['rev'],2)
        with self.assertRaisesRegex(ValueError,'Conflict'): self.call('save',**first)
        archive=self.call('bundle')['file']
        project=self.call('restore',files=[archive])['id']
        self.assertEqual([x['body'] for x in self.call('history',id=first['id'],project=project)['items']],['v2','**v1**'])
        out=self.call('attachment',project=project,sha=first['attachments'][0]['sha256'])
        self.assertEqual(Path(out['file']).read_bytes(),pic.read_bytes())
        page=Path(self.call('paper',project=project)['file'])
        self.assertIn('v2',page.read_text('utf8'))
        self.assertIn(t['id'],page.with_suffix('.md').read_text('utf8'))
        self.assertEqual(self.call('state',project=self.call('create',name='clean')['id'])['reports'],[])
        corrupt=self.root/'corrupt.zip'
        with zipfile.ZipFile(archive) as src,zipfile.ZipFile(corrupt,'w') as dst:
            for n in src.namelist():
                dst.writestr(n,b'bad' if n==first['attachments'][0]['sha256'] else src.read(n))
        with self.assertRaisesRegex(ValueError,'checksum'):self.call('restore',files=[str(corrupt)])
        self.assertEqual(len(self.call('state')['projects']),3)

    def test_markdown(self):
        fragment=self.call('markdown',text='**test** <script>x</script> ![x](https://example.com)')['html']
        self.assertIn('<strong>',fragment)
        self.assertNotIn('<script>',fragment)
        self.assertNotIn('<img',fragment)

    def test_timeline(self):
        t=self.call('timeline')
        self.assertEqual({x['detail']['event_id'] for x in t['rows']},{1,5,7})
        self.assertFalse(self.call('compare',left=t['id'],right=t['id'])['rows'])
        checked=self.call('against',left=t['id'],right=t['id'])
        self.assertTrue(checked['rows'])
        self.assertFalse(any(x['status']=='Review' for x in checked['rows']))

    def test_rule_versions_and_assessment(self):
        t=self.call('timeline')
        first=self.call('save',kind='Rule',title='test',type='Sigma',level='medium',links=[],body=rules.SIGMA,status='Hypothesis')
        second=self.call('save',**dict(first,body=first['body'].replace('extra.dll','absent.dll')))
        a,b=[self.call('testRule',type='Sigma',source=x['body'],id=t['id'],level='high') for x in (first,second)]
        self.assertIn('matched_query',a['rows'][0]['detail'])
        self.assertEqual(a['evidence']['priority'],'high')
        self.assertEqual(self.call('ruleDiff',left=a['id'],right=b['id'])['rows'][0]['status'],'Removed')
        self.assertEqual(self.call('save',kind='Assessment',status='Observed',verdict='False positive',title='Review',body='Fixture',index=0,links=[a['id']])['verdict'],'False positive')
        with self.assertRaises(ValueError):self.call('ruleDiff',left=a['id'],right=t['id'])

    def test_yara(self):
        d=self.call('testRule',type='YARA',source=rules.YARA,files=[str(ROOT/'build/lab/sensor1.dll')])
        self.assertTrue(d['rows'][0]['detail']['strings'][0]['offsets'])
        import yara
        with self.assertRaises(yara.SyntaxError):self.call('testRule',type='YARA',source='invalid',check=True)

    def test_pe(self):
        f=ROOT/'build/lab/probe1.exe'
        doc=self.call('scan',files=[str(f)])
        e=doc['evidence']
        self.assertTrue(e['dependencies'])
        self.assertTrue(all(0<=x<=8 for x in e['entropy']))
        self.assertEqual(inspectors.page(f,e['sha256'],'hex',0)['hex'][:4],'4d5a')
        with self.assertRaisesRegex(ValueError,'SHA-256'):inspectors.page(f,'0'*64,'hex',0)
        data=b'traceguardSTR\x00\x00'+'HelloWorldПривет'.encode('utf-16-le')
        text=self.root/'strings'
        text.write_bytes(data)
        hits=inspectors.page(text,digest(data),'strings',0)['items']
        self.assertEqual({i['encoding'] for i in hits},{'ascii','utf-16-le'})
        self.assertIn('Привет',hits[-1]['text'])
        sbom=json.loads(Path(self.call('sbom',id=doc['id'])['file']).read_bytes())
        self.assertEqual(sbom['metadata']['component']['bom-ref'],e['sha256'])
        self.assertEqual(len(sbom['components']),len(e['imports']))

    def test_workspace_state(self):
        state=self.call('state')
        self.assertEqual(set(state),{'projects','reports','items','states','templates'})
        self.assertEqual(set(state['templates']),{'Sigma','YARA'})

    def test_reproduction(self):
        d=self.call('study')
        self.assertEqual(d['evidence']['samples'],24)
        scores=self.call('benchmark',id=d['id'])
        self.assertEqual(len(scores['rows']),3)
        self.assertEqual(scores['rows'][-1]['detail']['f1'],1)
        self.assertEqual(self.call('repeat',id=d['id'])['rows'][0]['status'],'Match')

    def test_series(self):
        r=self.call('corpus')
        self.assertEqual((r['launches'],r['calibration'],r['modules']),(1054,124,3162))
        self.assertEqual(r['counts'],dict(total=2790,imports=900,first=465,scoped=0))
        self.assertTrue(all(x['changed']==['msys-iconv-2.dll'] for x in r['tools']))
