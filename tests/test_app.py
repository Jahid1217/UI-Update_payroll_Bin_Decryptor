import io
import json
import unittest
from pathlib import Path
from zipfile import ZipFile
from xml.etree import ElementTree

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from app import app, cache, KEY, IV


class ViewerTests(unittest.TestCase):
    def setUp(self):
        cache.clear()
        app.config['TESTING'] = True
        self.client = app.test_client()
        data = {'payrollHouseHolds': [{'houseHoldNumber': 'H001', 'firstName': '=TEST()', 'biometric': {'leftThumb': 'fixture', 'photo': 'fixture'}, 'payments': [{'householdId': 'H001'}], 'payrollAlternates': [{'firstName': 'Alternate', 'biometric': {}}]}]}
        self.payload = AES.new(bytes.fromhex(KEY), AES.MODE_CBC, bytes.fromhex(IV)).encrypt(pad(json.dumps(data).encode(),16))

    def upload(self, client=None):
        return (client or self.client).post('/api/upload', data={'files': [(io.BytesIO(self.payload),'valid.bin'), (io.BytesIO(b'invalid'),'broken.bin')]}, headers={'X-Viewer-Request':'1'})

    def test_batch_and_exports(self):
        result = self.upload()
        self.assertEqual(result.status_code,200)
        good,bad = result.json['files']
        self.assertEqual(good['cycles'],1)
        self.assertEqual([r['fingerprints'] for r in good['rows']],[1,0])
        self.assertEqual(good['rows'][1]['household'],'H001')
        self.assertIn('error',bad)
        csv = self.client.get('/api/export/csv')
        self.assertIn("'=TEST()",csv.data.decode('utf-8-sig'))
        self.assertIn('valid.bin',csv.data.decode('utf-8-sig'))
        excel = self.client.get('/api/export/xlsx')
        self.assertEqual(excel.status_code,200)
        with ZipFile(io.BytesIO(excel.data)) as z:
            for name in z.namelist():
                ElementTree.fromstring(z.read(name))
            self.assertNotIn(b'<f>',z.read('xl/worksheets/sheet1.xml'))

    def test_empty_leading_record_list_uses_later_key(self):
        # A new export can carry an empty payrollHouseHolds beside the real records.
        data = {'payrollHouseHolds': [], 'payrollDtos': [],
                'data': [{'houseHoldNumber': 'H9', 'firstName': 'Kept', 'biometric': {}}]}
        payload = AES.new(bytes.fromhex(KEY), AES.MODE_CBC, bytes.fromhex(IV)).encrypt(
            pad(json.dumps(data).encode(), 16))
        result = self.client.post('/api/upload?compact=1',
            data={'files': (io.BytesIO(payload), 'empty-first.bin')}, headers={'X-Viewer-Request': '1'})
        file = result.json['files'][0]
        self.assertNotIn('error', file)
        self.assertEqual([(row['household'], row['name']) for row in file['rows']], [('H9', 'Kept')])

    def test_specific_upload_errors_are_reported(self):
        def message(payload):
            result = self.client.post('/api/upload?compact=1',
                data={'files': (io.BytesIO(payload), 'x.bin')}, headers={'X-Viewer-Request': '1'})
            return result.json['files'][-1]['error']
        self.assertEqual(message(b''), 'Empty BIN file.')
        self.assertIn('Invalid AES block alignment', message(b'1234567'))
        not_utf8 = AES.new(bytes.fromhex(KEY), AES.MODE_CBC, bytes.fromhex(IV)).encrypt(pad(b'\xff\xfe', 16))
        self.assertIn('invalid UTF-8', message(not_utf8))

    def test_new_brotli_compressed_bin_format(self):
        import brotli
        data = {'binFileId': 'new', 'payrollHouseHolds': [{'houseHoldNumber': 'H7', 'firstName': 'New', 'payments': [{'householdId': 'H7'}],
                'biometric': {'leftThumb': 'Rk1SAA=='}, 'payrollAlternates': [{'firstName': 'Alt', 'biometric': {}}]}]}
        payload = AES.new(bytes.fromhex(KEY), AES.MODE_CBC, bytes.fromhex(IV)).encrypt(
            pad(brotli.compress(json.dumps(data).encode()), 16))
        file = self.client.post('/api/upload', data={'files': (io.BytesIO(payload), 'new.bin')},
                                headers={'X-Viewer-Request': '1'}).json['files'][-1]
        self.assertNotIn('error', file)
        self.assertEqual(file['data'], data)
        self.assertEqual([(r['role'], r['fingerprints'], r['fmr_count']) for r in file['rows']], [('BIN', 1, 1), ('ALT-1', 0, 0)])
        self.assertEqual(file['cycles'], 1)

    def test_payroll_summary_csv(self):
        def summary(query=''):
            response = self.client.get('/api/payroll-summary' + query)
            return response, response.data.decode('utf-8-sig').splitlines()
        response, lines = summary()  # nothing uploaded: header only
        self.assertEqual(response.status_code, 200)
        self.assertEqual(lines, ['Payroll Name,Households,Number of Payment Cycles'])
        second = {'payrollDtos': [{'householdNumber': f'H{i}', 'payments': [{'householdId': 1}, {'householdId': 2}],
                                   'alternates': [{'firstname': 'A'}]} for i in range(3)]}
        payload = AES.new(bytes.fromhex(KEY), AES.MODE_CBC, bytes.fromhex(IV)).encrypt(pad(json.dumps(second).encode(), 16))
        self.upload()  # valid.bin (1 household, 1 cycle) + broken.bin (failed)
        files = self.client.post('/api/upload', data={'files': (io.BytesIO(payload), '=second.bin')},
                                 headers={'X-Viewer-Request': '1'}).json['files']
        response, lines = summary()
        self.assertTrue(response.data.startswith(b'\xef\xbb\xbf'))
        self.assertIn('attachment', response.headers['Content-Disposition'])
        self.assertEqual(lines, ['Payroll Name,Households,Number of Payment Cycles',
                                 'valid.bin,1,1', "'=second.bin,3,6"])
        self.assertEqual(summary('?file=' + files[-1]['id'])[1][1:], ["'=second.bin,3,6"])
        self.assertEqual(self.client.get('/api/payroll-summary?file=missing').status_code, 404)
        self.assertEqual(self.client.get('/api/export/summary').status_code, 400)  # existing export API unchanged

    def test_lan_mode_requires_access_code(self):
        from app import LAN, LOGIN_ATTEMPTS
        remote = {'REMOTE_ADDR': '192.168.1.50'}
        lan_host = {'Host': '192.168.1.10:3000'}
        # Default (no --lan): LAN addresses stay blocked.
        self.assertEqual(self.client.get('/', headers=lan_host, environ_base=remote).status_code, 403)
        LAN.update(enabled=True, hosts={'192.168.1.10'}, code='SECRET42')
        try:
            phone = app.test_client()
            self.assertEqual(phone.get('/', headers=lan_host, environ_base=remote).status_code, 302)
            self.assertEqual(phone.get('/api/files', headers=lan_host, environ_base=remote).status_code, 401)
            self.assertEqual(phone.post('/api/upload', headers={**lan_host, 'X-Viewer-Request': '1'},
                                        environ_base=remote).status_code, 401)
            self.assertEqual(phone.get('/login', headers=lan_host, environ_base=remote).status_code, 200)
            self.assertEqual(phone.post('/login', data={'code': 'wrong'}, headers=lan_host, environ_base=remote).status_code, 401)
            self.assertEqual(phone.get('/', headers={'Host': 'evil.example'}, environ_base=remote).status_code, 403)
            # Cross-site posts stay blocked; a real browser's same-origin "Origin: null" form post is accepted.
            self.assertEqual(phone.post('/login', data={'code': 'SECRET42'}, headers={**lan_host, 'Origin': 'null'},
                                        environ_base=remote).status_code, 403)
            self.assertEqual(phone.post('/login', data={'code': 'SECRET42'}, headers={**lan_host, 'Origin': 'http://evil.example',
                                        'Sec-Fetch-Site': 'cross-site'}, environ_base=remote).status_code, 403)
            ok = phone.post('/login', data={'code': 'SECRET42'}, headers={**lan_host, 'Origin': 'null', 'Sec-Fetch-Site': 'same-origin'},
                            environ_base=remote)
            self.assertEqual(ok.status_code, 302)
            post = {**lan_host, 'X-Viewer-Request': '1'}
            uploaded = phone.post('/api/upload', data={'files': (io.BytesIO(self.payload), 'valid.bin')},
                                  headers=post, environ_base=remote)
            self.assertNotIn('error', uploaded.json['files'][0])
            self.assertEqual(phone.post('/api/clear', headers=post, environ_base=remote).status_code, 200)
            self.assertEqual(phone.get('/api/files', headers=lan_host, environ_base=remote).status_code, 200)  # still signed in
            # Another device cannot see this device's files; this computer needs no code.
            self.assertEqual(self.client.get('/api/files').json['files'], [])
            # Brute-force limit.
            attacker = app.test_client()
            other = {'REMOTE_ADDR': '192.168.1.66'}
            codes = [attacker.post('/login', data={'code': 'x'}, headers=lan_host, environ_base=other).status_code for _ in range(6)]
            self.assertEqual(codes, [401] * 5 + [429])
            self.assertEqual(attacker.post('/login', data={'code': 'SECRET42'}, headers=lan_host, environ_base=other).status_code, 429)
        finally:
            LAN.update(enabled=False, hosts=set(), code=None)
            LOGIN_ATTEMPTS.clear()

    def test_sessions_clear_and_request_protection(self):
        self.upload()
        self.assertEqual(app.test_client().get('/api/files').json['files'],[])
        self.assertEqual(self.client.post('/api/clear').status_code,403)
        self.assertEqual(self.client.post('/api/clear',headers={'X-Viewer-Request':'1','Origin':'http://elsewhere.test'}).status_code,403)
        self.assertEqual(self.client.get('/api/files',headers={'Host':'elsewhere.test'}).status_code,403)
        self.client.post('/api/clear',headers={'X-Viewer-Request':'1'})
        self.assertEqual(self.client.get('/api/files').json['files'],[])
        self.assertEqual(self.client.get('/api/export/csv').status_code,404)

    def test_real_sample_structure(self):
        samples = list(Path('.').glob('*.bin'))
        if not samples:
            self.skipTest('No local sample')
        with samples[0].open('rb') as source:
            result=self.client.post('/api/upload', data={'files': (source,'sample.bin')},headers={'X-Viewer-Request':'1'})
        self.assertEqual(result.status_code,200)
        self.assertNotIn('error',result.json['files'][0])
        self.assertGreater(len(result.json['files'][0]['rows']),0)

    def test_large_full_data_sections_and_download(self):
        data = {'metadata': 'Unicode: \u09ac\u09be\u0982\u09b2\u09be', 'payrollHouseHolds': [
            {'houseHoldNumber': f'H{i}', 'firstName': f'Person {i}',
             'biometric': {'photo': 'x' * 70000}} for i in range(3)], 'lastField': 'END'}
        payload = AES.new(bytes.fromhex(KEY), AES.MODE_CBC, bytes.fromhex(IV)).encrypt(
            pad(json.dumps(data).encode(), 16))
        result = self.client.post('/api/upload?compact=1&job=large-test',
            data={'files': (io.BytesIO(payload), 'large.bin')}, headers={'X-Viewer-Request': '1'})
        self.assertEqual(result.status_code, 200)
        file = result.json['files'][0]
        self.assertNotIn('data', file)
        self.assertNotIn('details', file['rows'][0])
        self.assertEqual(len(file['rows']), 3)
        self.assertLess(len(result.data), 10000)
        url = '/api/data/' + file['id']
        sections = []
        for page in range(20):
            section = self.client.get(url + f'?page={page}').json
            self.assertLessEqual(len(section['text']), 64000)
            sections.append(section['text'])
            if not section['has_more']:
                break
        self.assertGreater(len(sections), 3)
        self.assertEqual(json.loads(''.join(sections)), data)
        download = self.client.get(url + '?download=1')
        self.assertEqual(json.loads(download.data), data)
        self.assertIn('attachment', download.headers['Content-Disposition'])
        person = self.client.get(url + '?row=2').json
        # A person's large photo also spans sections without being truncated.
        person_next = self.client.get(url + '?row=2&page=1').json
        self.assertEqual(json.loads(person['text'] + person_next['text'])['person'], data['payrollHouseHolds'][2])
        self.assertEqual(self.client.get(url + '?row=-1').status_code, 400)
        self.assertEqual(self.client.get(url + '?page=-1').status_code, 400)
        self.assertEqual(self.client.get('/api/progress/large-test').json,
                         {'stage': 'Processing complete', 'percent': 100})
        stranger = app.test_client()
        self.assertEqual(stranger.get(url).status_code, 404)
        self.assertIsNone(stranger.get('/api/progress/large-test').json['percent'])
        self.client.post('/api/clear', headers={'X-Viewer-Request': '1'})
        self.assertEqual(self.client.get(url).status_code, 404)

    def test_upload_limits(self):
        self.assertEqual(self.client.post('/api/upload', headers={'X-Viewer-Request':'1'}).status_code,400)
        original_limit = app.config['MAX_CONTENT_LENGTH']
        self.assertEqual(original_limit, 1024 * 1024 * 1024)
        app.config['MAX_CONTENT_LENGTH']=100
        try:
            response = self.upload()
            self.assertEqual(response.status_code,413)
            self.assertEqual(response.json['error'], 'Upload limit is 1 GB per batch.')
        finally:
            app.config['MAX_CONTENT_LENGTH']=original_limit


if __name__ == '__main__':
    unittest.main()
