import base64

import dkim
import dns.resolver
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import app, verify_message


@pytest.fixture
def signed():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    record = b'v=DKIM1; k=rsa; p=' + base64.b64encode(public)
    raw = b'From: sender@example.com\r\nTo: receiver@example.net\r\nSubject: Test\r\n\r\nOriginal body\r\n'
    signature = dkim.sign(raw, b'test', b'example.com', private, include_headers=[b'from', b'to', b'subject'])
    return signature + raw, record


def test_valid_signature(signed):
    raw, record = signed
    def resolve(name, timeout):
        assert name.rstrip(b'.') == b'test._domainkey.example.com'
        return record
    result = verify_message(raw, resolve)['signatures'][0]
    assert result['status'] == 'pass'
    assert result['dns_record'] == record.decode()


def test_tampered_body(signed):
    raw, record = signed
    assert verify_message(raw.replace(b'Original body', b'Changed body'), lambda name, timeout: record)['signatures'][0]['status'] == 'fail'


def test_wrong_key(signed):
    raw, _ = signed
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    record = b'v=DKIM1; p=' + base64.b64encode(public)
    assert verify_message(raw, lambda name, timeout: record)['signatures'][0]['status'] == 'fail'


def test_dns_missing(signed):
    def missing(name, timeout):
        raise dns.resolver.NXDOMAIN()
    assert verify_message(signed[0], missing)['signatures'][0]['status'] == 'fail'


def test_dns_timeout(signed):
    def timeout(name, timeout):
        raise dns.resolver.LifetimeTimeout()
    assert verify_message(signed[0], timeout)['signatures'][0]['status'] == 'error'


def test_multiple_signatures(signed):
    raw, record = signed
    header = raw[:raw.index(b'\r\nFrom:') + 2]
    results = verify_message(header + raw, lambda name, timeout: record)
    assert results['signature_count'] == 2
    assert [r['status'] for r in results['signatures']] == ['pass', 'pass']


def test_upload(monkeypatch, signed):
    import io
    import app as module
    monkeypatch.setattr(module, 'dns_txt', lambda name, timeout: signed[1])
    client = app.test_client()
    assert client.get('/').status_code == 200
    response = client.post('/api/verify', data={'email': (io.BytesIO(signed[0]), 'sample.eml')})
    assert response.json['signatures'][0]['status'] == 'pass'
    assert response.headers['Cache-Control'] == 'no-store'
    assert client.post('/api/verify').status_code == 400
    assert client.post('/api/verify', data={'email': (io.BytesIO(b'bad'), 'bad.eml')}).status_code == 400


def test_unsigned():
    assert verify_message(b'From: a@example.com\r\n\r\nhello')['signature_count'] == 0


def test_doh_txt_chunks(monkeypatch):
    import app as module
    import dns.message
    import dns.rrset
    query = dns.message.make_query('test._domainkey.example.com', 'TXT')
    answer = dns.message.make_response(query)
    answer.answer.append(dns.rrset.from_text('test._domainkey.example.com.', 60, 'IN', 'TXT', '"v=DKIM1; " "p=abc"'))
    # Match the generated transaction ID, like a real server.
    class Response:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def read(self, limit):
            return answer.to_wire()
    def urlopen(request, timeout):
        import urllib.parse
        encoded = urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)['dns'][0]
        actual_query = dns.message.from_wire(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
        answer.id = actual_query.id
        return Response()
    monkeypatch.setattr(module.urllib.request, 'urlopen', urlopen)
    assert module.dns_txt(b'test._domainkey.example.com') == b'v=DKIM1; p=abc'
