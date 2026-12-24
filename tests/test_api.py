from __future__ import annotations
import binascii, struct, zlib
from fastapi.testclient import TestClient
from databreaker.app import app

PNG_SIG=b"\x89PNG\r\n\x1a\n"
def chunk(t,p): return struct.pack(">I",len(p))+t+p+struct.pack(">I",binascii.crc32(t+p)&0xffffffff)
def sample_png():
    ihdr=struct.pack(">IIBBBBB",1,1,8,2,0,0,0)
    return PNG_SIG+chunk(b"IHDR",ihdr)+chunk(b"tEXt",b"Author\x00Alice")+chunk(b"IDAT",zlib.compress(b"\x00\xff\x00\x00"))+chunk(b"IEND",b"")

def test_scan_clean_download_report_roundtrip():
    client=TestClient(app,base_url='http://127.0.0.1:8732')
    response=client.post('/api/scan',files=[('files',('sample.png',sample_png(),'image/png'))])
    assert response.status_code==200
    item=response.json()['files'][0]
    assert item['identity']['format']=='png'
    assert any(f['name']=='Author' for f in item['findings'])
    token=item['token']
    cleaned=client.post(f'/api/clean/{token}',data={'mode':'safe','profile':'compatibility'})
    assert cleaned.status_code==200
    assert cleaned.json()['sanitized']['validation']['ok']
    assert client.get(f'/api/download/{token}').status_code==200
    report=client.get(f'/api/report/{token}.json')
    assert report.status_code==200 and report.json()['tool']=='DataBreaker'


def test_direct_clean_is_stateless_multipart():
    client=TestClient(app,base_url='http://127.0.0.1:8732')
    response=client.post(
        '/api/clean-direct',
        files={'file':('sample.png',sample_png(),'image/png')},
        data={'mode':'safe','profile':'compatibility','preserve_color_profile':'true','preserve_archive_timestamps':'false'},
    )
    assert response.status_code==200
    assert response.headers['content-type'].startswith('multipart/form-data; boundary=')
    assert b'name="result"' in response.content
    assert b'name="file"' in response.content
    assert b'"validation_ok": true' in response.content


def test_other_websites_cannot_use_the_local_app():
    client=TestClient(app,base_url='http://127.0.0.1:8732')
    files=[('files',('sample.png',sample_png(),'image/png'))]
    assert client.post('/api/scan',files=files,headers={'Origin':'https://evil.test'}).status_code==403
    assert client.post('/api/scan',files=files,headers={'Origin':'null'}).status_code==403
    assert client.post('/api/scan',files=files,headers={'Origin':'http://127.0.0.1:8732'}).status_code==200
    # DNS rebinding: the attacker's own name resolves to 127.0.0.1
    assert client.get('/api/runtime',headers={'Host':'evil.test:8732'}).status_code==403
    assert client.get('/api/runtime',headers={'Host':'localhost:8732'}).status_code==200


def test_old_files_are_evicted(monkeypatch):
    from databreaker import app as module
    monkeypatch.setattr(module,'MAX_SESSIONS',2)
    client=TestClient(app,base_url='http://127.0.0.1:8732')
    tokens=[client.post('/api/scan',files=[('files',('s.png',sample_png(),'image/png'))]).json()['files'][0]['token'] for _ in range(3)]
    assert len(module.SESSIONS)==2
    assert not (module.WORK/tokens[0]).exists() and (module.WORK/tokens[2]).exists()
