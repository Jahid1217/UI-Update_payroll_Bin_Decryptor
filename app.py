import csv
import io
import json
import os
import secrets
import time
from threading import RLock
from zipfile import ZipFile, ZIP_DEFLATED
from xml.sax.saxutils import escape

try:
    import flask  # noqa: F401
except ModuleNotFoundError:
    # Started with a Python that lacks the dependencies (e.g. system python3):
    # re-launch the same command with the project's .venv interpreter if present.
    import sys
    from pathlib import Path
    _venv = Path(__file__).resolve().parent / '.venv'
    _python = _venv / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    if _python.exists() and Path(sys.prefix).resolve() != _venv.resolve():
        os.execv(str(_python), [str(_python), *sys.argv])
    raise SystemExit('Flask is not installed. Run:\n  python3 -m venv .venv\n  .venv/bin/pip install -r requirements.txt\n'
                     'then start the app again.')

from flask import Flask, jsonify, request, session, send_file, Response, redirect
from Bin import decrypt_aes_cbc_pkcs7, hex_to_bytes, check_fingerprints, check_fingerprint_templates, count_household_ids, is_fmr

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config.update(MAX_CONTENT_LENGTH=1024 * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict')
KEY = os.environ.get('BIN_AES_KEY', 'dd8de506bd4a90418afe9372f01b979b6f0df2e8aae22ec90b09a0bc197dc80c')
IV = os.environ.get('BIN_AES_IV', '4a6f8e2f8a0c5d3e4b6c8d9e0f1a2b3c')
cache = {}
lock = RLock()
HEADERS = ['File', 'Household', 'Role', 'Name', 'Photo', 'Fingerprints', 'Status', 'FMR signatures', 'Invalid / non-FMR templates']


def state():
    with lock:
        now = time.monotonic()
        for key in list(cache):
            if now - cache[key]['touched'] > 1800:
                del cache[key]
        token = session.get('token')
        if token not in cache:
            token = secrets.token_urlsafe(32)
            session['token'] = token
            cache[token] = {'files': [], 'touched': now}
        cache[token]['touched'] = now
        return cache[token]


RECORD_KEYS = ('payrollHouseHolds', 'payrollDtos', 'data', 'households', 'records')


class BinError(ValueError):
    """A BIN processing problem that has a safe, user-facing message."""


def extract(data):
    """Find the household list exactly as Bin.py does: the first non-empty list wins."""
    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        records = next((data[key] for key in RECORD_KEYS
                        if isinstance(data.get(key), list) and data[key]), None)
        if records is None:
            if not any(isinstance(data.get(key), list) for key in RECORD_KEYS):
                raise BinError('Unsupported household structure: no payrollHouseHolds, payrollDtos, data, households or records list was found.')
            records = []  # every supported key is an empty list, so the file has no households
    else:
        raise BinError(f'Unsupported household structure: decrypted JSON is {type(data).__name__}, not a list or object.')
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise BinError(f'Unsupported household structure: record {index + 1} is {type(record).__name__}, not an object.')
    return records


def read_upload(uploaded):
    """Return every uploaded byte, unmodified, and confirm none were lost."""
    expected = uploaded.content_length or 0
    payload = uploaded.read()
    if payload is None:
        payload = b''
    if expected and len(payload) < expected:
        extra = uploaded.read()  # a short read can leave the rest of the stream unread
        if extra:
            payload += extra
    if expected and len(payload) < expected:
        raise BinError(f'File upload was truncated: {len(payload)} of {expected} bytes arrived. Add the file again.')
    if not payload:
        raise BinError('Empty BIN file.')
    if len(payload) % 16:
        raise BinError(f'Invalid AES block alignment: {len(payload)} bytes is not a multiple of 16, so the file is truncated or is not an AES BIN file.')
    return payload


def decrypt_upload(payload):
    """Decrypt with Bin.py's AES-256-CBC/PKCS7 helper, keeping text errors separate."""
    try:
        return decrypt_aes_cbc_pkcs7(payload, hex_to_bytes(KEY), hex_to_bytes(IV))
    except UnicodeDecodeError as exc:
        raise BinError(f'Decryption produced invalid UTF-8 at byte {exc.start} ({exc.reason}). The content is neither plain UTF-8 JSON nor Brotli-compressed JSON, so the file is damaged or uses an unsupported format.') from exc
    except ValueError as exc:
        raise BinError(f'AES decryption failed: {exc} Check the file and the configured BIN_AES_KEY/BIN_AES_IV.') from exc


def parse_json(decoded):
    try:
        return json.loads(decoded)
    except json.JSONDecodeError as exc:
        raise BinError(f'JSON parsing failed at line {exc.lineno}, column {exc.colno}: {exc.msg}.') from exc


def person_row(person, household, role):
    if not isinstance(person, dict):
        raise BinError(f'Invalid person record ({role}): expected an object, got {type(person).__name__}.')
    biometric = person.get('biometric') or {}
    if not isinstance(biometric, dict):
        raise BinError(f'Invalid biometric record ({role}): expected an object, got {type(biometric).__name__}.')
    try:
        count, fingers = check_fingerprints(biometric)
        templates = check_fingerprint_templates(biometric)
    except (TypeError, ValueError, AttributeError, KeyError) as exc:
        raise BinError(f'Fingerprint processing failed ({role}): {type(exc).__name__}.') from exc
    valid = sum(value == 'FMR signature' for value in templates.values())
    name = ' '.join(str(person.get(k) or person.get(k.lower()) or '') for k in ['firstName', 'lastName']).strip() or 'Unknown'
    return {'household': str(person.get('houseHoldNumber') or person.get('householdNumber') or household), 'role': role, 'name': name, 'photo': bool(biometric.get('photo')), 'fingerprints': int(count), 'fmr_count': valid, 'invalid_templates': len(fingers) - valid, 'template_checks': templates, 'status': 'Present' if fingers else 'Missing fingerprints', 'details': person}


# ---- Optional same-Wi-Fi (LAN) access: off unless started with `python3 app.py --lan` ----
LAN = {'enabled': False, 'hosts': set(), 'code': None}
LOGIN_ATTEMPTS = {}  # client IP -> list of recent failed-attempt times
LOGIN_LIMIT, LOGIN_WINDOW = 5, 300  # 5 wrong codes per 5 minutes per device


def lan_addresses():
    """This computer's network names/addresses that LAN users may type in the browser."""
    import socket
    hosts = set()
    try:  # address of the interface used for the local network (no packet is sent)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(('10.255.255.255', 1))
            hosts.add(probe.getsockname()[0])
    except OSError:
        pass
    name = socket.gethostname()
    hosts.update({name, f'{name}.local'})
    try:
        hosts.update(info[4][0] for info in socket.getaddrinfo(name, None, socket.AF_INET))
    except OSError:
        pass
    hosts.update(h.strip() for h in os.environ.get('BIN_VIEWER_HOSTS', '').split(',') if h.strip())
    return {h for h in hosts if not h.startswith('127.')}


def same_origin_post():
    origin = request.headers.get('Origin')
    if not origin or origin == request.host_url.rstrip('/'):
        return True
    # Under Referrer-Policy: no-referrer, browsers send "Origin: null" even for same-origin
    # form posts. Sec-Fetch-Site is set by the browser itself and cannot be forged by a page.
    return origin == 'null' and request.headers.get('Sec-Fetch-Site') == 'same-origin'


def from_this_computer():
    return request.remote_addr in ('127.0.0.1', '::1')


def login_page(message='', status=200):
    note = f'<p id="message" role="alert">{escape(message)}</p>' if message else ''
    html = ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="same-origin">'
            '<title>Payroll BIN File Viewer</title>'
            '<link rel="icon" type="image/svg+xml" href="/static/favicon.svg"><link rel="stylesheet" href="/static/style.css"></head>'
            '<body><header><div class="brand">B<span>BIN VIEWER</span></div><span class="privacy">● Local network</span></header>'
            '<main><div class="intro"><span class="eyebrow">ACCESS REQUIRED</span><h1>Enter the access code</h1>'
            '<p>Ask the person running the viewer for the code shown in their terminal.</p></div>'
            f'{note}<form method="post" action="/login" class="filters"><label>Access code'
            '<input name="code" type="password" autocomplete="off" autofocus required></label>'
            '<button type="submit">Open viewer →</button></form></main></body></html>')
    return Response(html, status=status, mimetype='text/html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if not LAN['enabled'] or from_this_computer() or session.get('lan_ok'):
        return redirect('/')
    if request.method == 'GET':
        return login_page()
    ip, now = request.remote_addr, time.monotonic()
    with lock:
        recent = [t for t in LOGIN_ATTEMPTS.get(ip, []) if now - t < LOGIN_WINDOW]
        LOGIN_ATTEMPTS[ip] = recent
        if len(recent) >= LOGIN_LIMIT:
            return login_page('Too many wrong codes. Wait 5 minutes and try again.', 429)
    if secrets.compare_digest(request.form.get('code', '').strip().encode(), LAN['code'].encode()):
        with lock:
            LOGIN_ATTEMPTS.pop(ip, None)
        session['lan_ok'] = True
        return redirect('/')
    with lock:
        LOGIN_ATTEMPTS[ip].append(now)
    return login_page('Wrong access code.', 401)


@app.before_request
def local_only():
    if request.host.split(':')[0] not in ('localhost', '127.0.0.1') and not (
            LAN['enabled'] and request.host.split(':')[0] in LAN['hosts']):
        return jsonify(error='Use localhost or 127.0.0.1 to access this local viewer.'), 403
    if LAN['enabled'] and not from_this_computer() and not session.get('lan_ok'):
        if request.endpoint in ('login', 'static', 'favicon'):
            if request.method == 'POST' and not same_origin_post():
                return jsonify(error='Invalid request origin'), 403
            return None  # the login form cannot send X-Viewer-Request
        if request.path.startswith('/api/'):
            return jsonify(error='Access code required. Reload the page to sign in.'), 401
        return redirect('/login')
    if request.method == 'POST':
        if request.headers.get('X-Viewer-Request') != '1':
            return jsonify(error='Invalid viewer request'), 403
        if not same_origin_post():
            return jsonify(error='Invalid request origin'), 403


@app.after_request
def private(response):
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    return response


@app.errorhandler(413)
def too_large(error):
    return jsonify(error='Upload limit is 1 GB per batch.'), 413


@app.route('/')
def index():
    return app.send_static_file('index.html')


@app.get('/favicon.ico')
def favicon():
    return app.send_static_file('favicon.svg')


@app.get('/api/files')
def files():
    return jsonify(files=visible_files(state()))


def visible_files(current):
    if request.args.get('compact') != '1':
        return current['files']
    return [{**{k: v for k, v in f.items() if k not in ('data', 'rows')},
             'rows': [{k: v for k, v in row.items() if k != 'details'} for row in f['rows']]}
            for f in current['files']]


@app.get('/api/progress/<job>')
def progress(job):
    return jsonify(state().get('progress', {}).get(job, {'stage': 'Receiving upload', 'percent': None}))


@app.get('/api/data/<file_id>')
def full_data(file_id):
    item = next((f for f in state()['files'] if f['id'] == file_id and not f.get('error')), None)
    if item is None:
        return jsonify(error='File is no longer available. Upload it again.'), 404
    data = item['data']
    if 'row' in request.args:
        row = request.args.get('row', type=int)
        if row is None or row < 0 or row >= len(item['rows']):
            return jsonify(error='Invalid record'), 400
        record = item['rows'][row]
        data = {'fingerprintTemplateChecks': record['template_checks'], 'person': record['details']}
    encoder = json.JSONEncoder(ensure_ascii=True, indent=2)
    if request.args.get('download') == '1':
        return Response(encoder.iterencode(data), mimetype='application/json',
                        headers={'Content-Disposition': 'attachment; filename="decrypted-data.json"'})
    page = request.args.get('page', default=0, type=int)
    if page is None or page < 0:
        return jsonify(error='Invalid page'), 400
    size = 64000
    start, end = page * size, (page + 1) * size
    parts, position, more = [], 0, False
    for chunk in encoder.iterencode(data):
        chunk_end = position + len(chunk)
        if chunk_end > start and position < end:
            parts.append(chunk[max(0, start - position):end - position])
        position = chunk_end
        if position > end:
            more = True
            break
    return jsonify(text=''.join(parts), page=page, has_more=more, start=start)


@app.post('/api/upload')
def upload():
    current = state()
    job = request.args.get('job', '')[:80]
    with lock:
        current['progress'] = {job: {'stage': 'Receiving upload', 'percent': None}}
    def report(stage, percent=None):
        with lock:
            current['progress'][job] = {'stage': stage, 'percent': percent}
    incoming = request.files.getlist('files')
    if not incoming:
        return jsonify(error='Choose at least one BIN file.'), 400
    current = state()
    if len(current['files']) + len(incoming) > 50:
        return jsonify(error='Maximum 50 files. Clear results before uploading more.'), 400
    results = []
    for file_index, uploaded in enumerate(incoming):
        name = (uploaded.filename or 'Unnamed').replace('\\', '/').split('/')[-1]
        result = {'id': secrets.token_hex(12), 'name': name, 'rows': [], 'cycles': 0}
        try:
            if not name.lower().endswith('.bin'):
                raise BinError('Only .bin files are supported.')
            report(f'Reading file {file_index + 1} of {len(incoming)}')
            payload = read_upload(uploaded)
            report(f'Decrypting file {file_index + 1} of {len(incoming)}')
            decoded = decrypt_upload(payload)
            del payload
            report(f'Parsing file {file_index + 1} of {len(incoming)}')
            data = parse_json(decoded)
            del decoded
            records = extract(data)
            rows = []
            for record_index, household in enumerate(records):
                if record_index % 100 == 0:
                    report(f'Processing file {file_index + 1} of {len(incoming)}: household {record_index + 1} of {len(records)}',
                           100 * (file_index + record_index / max(1, len(records))) / len(incoming))
                number = household.get('houseHoldNumber') or household.get('householdNumber') or 'N/A'
                try:
                    rows.append(person_row(household, number, 'BIN'))
                except BinError as exc:
                    raise BinError(f'Household {record_index + 1} could not be processed: {exc}') from exc
                alternates = household.get('payrollAlternates') or household.get('alternates') or []
                if not isinstance(alternates, list):
                    raise BinError(f'Invalid alternate records in household {record_index + 1}: expected a list, got {type(alternates).__name__}.')
                for alternate_index, person in enumerate(alternates, 1):
                    try:
                        rows.append(person_row(person, number, f'ALT-{alternate_index}'))
                    except BinError as exc:
                        raise BinError(f'Household {record_index + 1}, alternate {alternate_index} could not be processed: {exc}') from exc
            report(f'Counting payment entries in file {file_index + 1} of {len(incoming)}')
            result.update(rows=rows, cycles=count_household_ids(data), data=data)
        except BinError as exc:
            result['error'] = str(exc)
        except MemoryError:
            result['error'] = 'Not enough memory to process this file. Close other programs, clear results, and try a smaller file.'
        except OSError:
            result['error'] = 'Could not read the uploaded file. Add it again.'
        except Exception as exc:
            result['error'] = f'Unexpected {type(exc).__name__} while processing this file.'
        results.append(result)
    with lock:
        current['files'].extend(results)
    report('Processing complete', 100)
    return jsonify(files=visible_files(current))


@app.post('/api/clear')
def clear():
    with lock:
        cache.pop(session.get('token'), None)
        signed_in = session.get('lan_ok')
        session.clear()
        if signed_in:  # Clear all removes results, not the LAN sign-in
            session['lan_ok'] = True
    return jsonify(ok=True)


def safe_cell(value):
    value = str(value)
    return "'" + value if value.lstrip().startswith(('=', '+', '-', '@')) else value


def xlsx(rows):
    output = io.BytesIO()
    body = ''.join('<row>' + ''.join(f'<c t="inlineStr"><is><t xml:space="preserve">{escape(str(v))}</t></is></c>' for v in row) + '</row>' for row in rows)
    with ZipFile(output, 'w', ZIP_DEFLATED) as archive:
        archive.writestr('[Content_Types].xml', '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
        archive.writestr('_rels/.rels', '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        archive.writestr('xl/workbook.xml', '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Payroll" sheetId="1" r:id="rId1"/></sheets></workbook>')
        archive.writestr('xl/_rels/workbook.xml.rels', '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
        archive.writestr('xl/worksheets/sheet1.xml', '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' + body + '</sheetData></worksheet>')
    output.seek(0)
    return output


@app.get('/api/export/<kind>')
def export(kind):
    selected = [f for f in state()['files'] if not f.get('error') and (not request.args.get('file') or f['id'] == request.args['file'])]
    if not selected:
        return jsonify(error='No successful files to export'), 404
    rows = [HEADERS] + [[f['name'], r['household'], r['role'], r['name'], 'Present' if r['photo'] else 'Missing', r['fingerprints'], r['status'], r['fmr_count'], r['invalid_templates']] for f in selected for r in f['rows']]
    if kind == 'csv':
        output = io.StringIO(newline='')
        csv.writer(output).writerows([[safe_cell(v) for v in row] for row in rows])
        return send_file(io.BytesIO(output.getvalue().encode('utf-8-sig')), mimetype='text/csv', as_attachment=True, download_name='payroll.csv')
    if kind == 'xlsx':
        return send_file(xlsx(rows), mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', as_attachment=True, download_name='payroll.xlsx')
    return jsonify(error='Unsupported export format'), 400


SUMMARY_HEADERS = ['Payroll Name', 'Households', 'Number of Payment Cycles']


@app.get('/api/payroll-summary')
def payroll_summary():
    """One CSV row per successfully processed payroll, built from stored results.

    Households is len(records): upload adds exactly one 'BIN' row per household
    record. Payment cycles is the stored count_household_ids(data) value.
    Optional ?file=<id> limits the report to one payroll.
    """
    file_id = request.args.get('file')
    successful = [f for f in state()['files'] if not f.get('error')]
    if file_id:
        successful = [f for f in successful if f['id'] == file_id]
        if not successful:
            return jsonify(error='Payroll file is no longer available. Upload it again.'), 404
    output = io.StringIO(newline='')
    writer = csv.writer(output)
    writer.writerow(SUMMARY_HEADERS)  # with no successful files, the report is the header row only
    for f in successful:
        households = sum(1 for row in f['rows'] if row['role'] == 'BIN')
        writer.writerow([safe_cell(f['name']), households, f['cycles']])
    return send_file(io.BytesIO(output.getvalue().encode('utf-8-sig')), mimetype='text/csv',
                     as_attachment=True, download_name='payroll-summary.csv')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Payroll BIN File Viewer')
    parser.add_argument('--lan', action='store_true',
                        help='also allow other devices on the same Wi-Fi/network (access code required)')
    parser.add_argument('--port', type=int, default=3000)
    args = parser.parse_args()
    bind = '127.0.0.1'
    if args.lan:
        alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'
        code = os.environ.get('BIN_VIEWER_ACCESS_CODE') or ''.join(secrets.choice(alphabet) for _ in range(8))
        LAN.update(enabled=True, hosts=lan_addresses(), code=code)
        bind = '0.0.0.0'
        print('\n' + '=' * 60)
        print('  LAN mode: devices on the same Wi-Fi can open:')
        for host in sorted(LAN['hosts']):
            print(f'    http://{host}:{args.port}')
        print(f'  Access code: {code}')
        print('  (This computer: http://127.0.0.1:%d, no code needed)' % args.port)
        print('  Traffic is plain HTTP. Use only on a trusted private network.')
        print('=' * 60 + '\n')
    app.run(host=bind, port=args.port, debug=False)
