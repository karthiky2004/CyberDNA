import unittest,tempfile,os,json,struct
from pathlib import Path
from fastapi.testclient import TestClient
from engine import fixture,extract
from train import train

class Lab(unittest.TestCase):
    def test_static(self):
        data=bytearray(fixture(0))
        struct.pack_into('<I',data,244,2)
        struct.pack_into('<II',data,256,4096,40)
        data[512:660]=bytes(148)
        struct.pack_into('<5I',data,512,4160,0,0,4176,4160)
        struct.pack_into('<I',data,576,4200)
        data[592:601]=b'test.dll\0'
        data[618:623]=b'Read\0'
        self.assertEqual(extract(data)['imports'],['test.dll!Read'])
    def test_workflow(self):
        old=os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            os.chdir(d)
            try:
                import app
                c=TestClient(app.app)
                self.assertEqual(c.get('/history').status_code,401)
                c.headers.update({'X-Key':app.key})
                self.assertEqual(c.post('/analyze?name=x',content=b'MZ').status_code,422)
                self.assertEqual(c.post('/analyze?name=x',content=bytes(16777217)).status_code,413)
                sha=c.post('/demo').json()[0]
                c.post('/demo')
                self.assertEqual(len(c.get('/history').json()),5)
                self.assertEqual(len(c.get('/result/'+sha).json()['matches']),4)
                self.assertTrue(c.get('/pdf/'+sha).content.startswith(b'%PDF'))
                c.delete('/result/'+sha)
                self.assertEqual(c.get('/result/'+sha).status_code,404)
                self.assertEqual(c.post('/analyze?name=x',content=fixture(0)).json(),sha)
                app.db.close()
            finally: os.chdir(old)
    def test_training(self):
        old=os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            os.chdir(d)
            try:
                manifest='path,label,group\n'
                for i in range(6):
                    Path(f'{i}.json').write_text(json.dumps(extract(fixture(i))))
                    manifest+=f'{i}.json,{i//3},{i%3}\n'
                Path('labels.csv').write_text(manifest)
                train('labels.csv')
                self.assertTrue(Path('evaluation.json').exists())
            finally: os.chdir(old)
