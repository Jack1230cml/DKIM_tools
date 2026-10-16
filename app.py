"""Verify original RFC 5322 messages against current DNS DKIM keys."""
import re
import base64
import urllib.request
import urllib.error
import time
from email import policy
from email.parser import BytesParser

import dkim
import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024
MAX_SIGNATURES = 10


def dns_txt(name, timeout=5):
    query = dns.message.make_query(name.decode('ascii'), 'TXT')
    encoded = base64.urlsafe_b64encode(query.to_wire()).rstrip(b'=').decode('ascii')
    request = urllib.request.Request('https://dns.google/dns-query?dns=' + encoded,
                                     headers={'Accept': 'application/dns-message'})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            answer = dns.message.from_wire(response.read(65536))
    except (urllib.error.URLError, OSError) as exc:
        raise dns.exception.DNSException('DNS-over-HTTPS unavailable') from exc
    if not query.is_response(answer):
        raise dns.exception.DNSException('Unexpected DNS response')
    if answer.rcode() == dns.rcode.NXDOMAIN:
        raise dns.resolver.NXDOMAIN()
    if answer.rcode() != dns.rcode.NOERROR:
        raise dns.exception.DNSException('DNS server error')
    # Accept TXT only for the requested name or its CNAME chain.
    owner = query.question[0].name
    for _ in range(10):
        aliases = [r.target for rr in answer.answer if rr.name == owner
                   and rr.rdtype == dns.rdatatype.CNAME for r in rr]
        if not aliases:
            break
        owner = aliases[0]
    records = [b''.join(r.strings) for rr in answer.answer
               if rr.name == owner and rr.rdtype == dns.rdatatype.TXT for r in rr]
    if not records:
        raise dns.resolver.NoAnswer()
    if len(records) != 1:
        raise ValueError('DNS 必須只有一個 DKIM TXT record；同一個 record 內的分段會自動合併。')
    return records[0]


def verify_message(raw, resolver=None):
    resolver = resolver or dns_txt
    if b'\r\n\r\n' not in raw and b'\n\n' not in raw:
        raise ValueError('郵件缺少 header 與 body 之間的空白行。請上傳完整原始 .eml。')
    message = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
    signatures = message.get_all('DKIM-Signature', [])
    results = []
    deadline = time.monotonic() + 20
    cache = {}
    for index, header in enumerate(signatures[:MAX_SIGNATURES]):
        tags = {}
        for part in str(header).split(';'):
            if '=' in part:
                key, value = part.split('=', 1)
                tags[key.strip()] = value.strip()
        item = {'index': index + 1, 'domain': tags.get('d', ''),
                'selector': tags.get('s', ''), 'algorithm': tags.get('a', ''),
                'dns_name': '', 'dns_record': '', 'status': 'error', 'detail': ''}
        def lookup(name, timeout=5):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('驗證已超過 20 秒，請稍後重試。')
            # Prevent malformed headers from turning into arbitrary DNS queries.
            decoded = name.decode('ascii').rstrip('.')
            if len(decoded) > 253 or not all(re.fullmatch(r'[A-Za-z0-9_-]{1,63}', label) for label in decoded.split('.')):
                raise ValueError('DKIM DNS 名稱格式無效。')
            item['dns_name'] = decoded
            if name not in cache:
                cache[name] = resolver(name, timeout=min(timeout, remaining))
            record = cache[name]
            item['dns_record'] = record.decode('ascii', errors='replace') if record else ''
            return record
        try:
            valid = dkim.DKIM(raw, timeout=5).verify(idx=index, dnsfunc=lookup)
            item['status'] = 'pass' if valid else 'fail'
            item['detail'] = '簽章及已簽署內容與目前 DNS public key 相符。' if valid else '驗證未通過：簽章、內容或 DNS key 不相符，或 key 無效／已撤銷。'
            if 'l' in tags:
                item['detail'] += ' 注意：此簽章使用 l=，可能未涵蓋整個郵件本文。'
        except dkim.ValidationError as exc:
            item['status'] = 'fail'
            item['detail'] = '簽章驗證失敗：' + str(exc)[:300]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            item['status'] = 'fail'
            item['detail'] = '找不到 DKIM DNS TXT record。'
        except (dns.exception.DNSException, TimeoutError):
            item['detail'] = 'DNS 查詢失敗或逾時；目前無法判斷簽章是否有效。'
        except (dkim.DKIMException, ValueError, UnicodeError) as exc:
            item['detail'] = '郵件簽章或 DNS key 格式錯誤：' + str(exc)[:300]
        results.append(item)
    return {'signatures': results, 'signature_count': len(signatures),
            'truncated': len(signatures) > MAX_SIGNATURES,
            'message': '郵件沒有 DKIM-Signature。' if not signatures else ''}


@app.get('/')
def index():
    return render_template('index.html')


@app.post('/api/verify')
def verify():
    upload = request.files.get('email')
    if not upload or not upload.filename:
        return jsonify(error='請選擇一個 .eml 郵件檔案。'), 400
    raw = upload.read()
    if not raw:
        return jsonify(error='檔案是空的。'), 400
    try:
        return jsonify(verify_message(raw))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400


@app.errorhandler(413)
def too_large(_):
    return jsonify(error='檔案太大，連同上傳資料上限為 10 MiB。'), 413


@app.after_request
def privacy(response):
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response
