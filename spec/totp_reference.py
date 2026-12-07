"""Reference implementation of verification codes (PRJ-018), for tests only.

Clients do all of this, never the server: it stores each code as a blob encrypted
under the DEK and never sees a URI. This file is the one executable definition of
the rules, and what tests/vectors/totp_v1.json is generated from. The iOS, Android
and web codecs must give the same answers for every case in that file.

    code        RFC 6238: HMAC(secret, 8 byte big-endian floor(t / period)), dynamic
                truncation, & 0x7FFFFFFF, mod 10^digits, zero padded
    base32      RFC 4648 alphabet, any case; whitespace, '-' and '=' are dropped;
                leftover bits under a byte are ignored
    parse       otpauth://totp/<label>?secret=&issuer=&algorithm=&digits=&period=
                or a bare base32 key of 16 characters or more; refusals carry a
                reason code
    canonical   the one URI string all clients store for a code
    migration   Google Authenticator's otpauth-migration://offline?data=<protobuf>
    rename      a record's issuer and account changed, every other key kept
    link        a record's link to a password set or removed, every other key kept
    suggest     which codes to offer linking to which passwords (name_key matching)
"""

import base64
import hashlib
import hmac
import struct
from urllib.parse import quote, unquote

B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
HASHES = {'SHA1': hashlib.sha1, 'SHA256': hashlib.sha256, 'SHA512': hashlib.sha512}
DEFAULTS = {'algorithm': 'SHA1', 'digits': 6, 'period': 30}
MIN_DIGITS, MAX_DIGITS = 6, 8
MAX_PERIOD = 300
# A key typed or pasted by hand must decode to at least 10 bytes (16 characters, the
# shortest real sites issue), so a stray word is not taken for a key. A URI from a
# site's QR code, or a code exported by another authenticator, is taken as it is.
MIN_BARE_KEY_BYTES = 10

# Reasons a text is refused. Each client turns them into its own words.
REASONS = ('not_otpauth', 'migration', 'hotp', 'no_secret', 'bad_secret',
           'algorithm', 'digits', 'period', 'not_migration', 'bad_data')


class Refused(ValueError):
    def __init__(self, reason):
        assert reason in REASONS, reason
        super().__init__(reason)
        self.reason = reason


# ── base32 ────────────────────────────────────────────────────────────────────

def base32_decode(text):
    cleaned = ''.join(ch for ch in text if not ch.isspace() and ch not in '-=').upper()
    if not cleaned:
        raise Refused('no_secret')
    out = bytearray()
    value = bits = 0
    for ch in cleaned:
        index = B32.find(ch)
        if index < 0:
            raise Refused('bad_secret')
        value = (value << 5) | index
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((value >> bits) & 0xFF)
            value &= (1 << bits) - 1
    if not out:
        raise Refused('bad_secret')
    return bytes(out)


def base32_encode(data):
    out = []
    value = bits = 0
    for byte in data:
        value = (value << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(B32[(value >> bits) & 31])
            value &= (1 << bits) - 1
    if bits:
        out.append(B32[(value << (5 - bits)) & 31])
    return ''.join(out)


# ── codes ─────────────────────────────────────────────────────────────────────

def code(secret, t, algorithm='SHA1', digits=6, period=30):
    """The code for unix time t (whole seconds), secret as bytes."""
    counter = t // period
    mac = hmac.new(secret, struct.pack('>Q', counter), HASHES[algorithm]).digest()
    offset = mac[-1] & 0x0F
    number = struct.unpack('>I', mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10 ** digits)).zfill(digits)


def remaining(t, period=30):
    """Seconds left in the window that holds t, 1 to period."""
    return period - (t % period)


# ── parsing ───────────────────────────────────────────────────────────────────

def _int_param(value, low, high, reason):
    if not value.isascii() or not value.isdigit():
        raise Refused(reason)
    number = int(value)
    if not low <= number <= high:
        raise Refused(reason)
    return number


def _query(query):
    """Parameter names any case, first one wins, '+' is a space, then %XX."""
    params = {}
    for pair in query.split('&'):
        if not pair:
            continue
        name, _, value = pair.partition('=')
        name = name.lower()
        if name not in params:
            params[name] = unquote(value.replace('+', ' '))
    return params


def entry(issuer, account, secret, algorithm='SHA1', digits=6, period=30):
    """A parsed code: what every client holds, with its canonical URI."""
    canonical_secret = base32_encode(secret)
    return {
        'issuer': issuer,
        'account': account,
        'secret': canonical_secret,
        'algorithm': algorithm,
        'digits': digits,
        'period': period,
        'uri': canonical_uri(issuer, account, canonical_secret, algorithm, digits, period),
    }


def parse(text):
    """An otpauth://totp URI or a bare base32 key, as an entry. Raises Refused."""
    s = text.strip()
    lower = s.lower()
    if lower.startswith('otpauth-migration://'):
        raise Refused('migration')
    if not lower.startswith('otpauth://'):
        if '://' in s:
            raise Refused('not_otpauth')
        secret = base32_decode(s)
        if len(secret) < MIN_BARE_KEY_BYTES:
            raise Refused('bad_secret')
        return entry('', '', secret)

    rest = s[len('otpauth://'):].split('#', 1)[0]
    kind, _, rest = rest.partition('/')
    kind = kind.lower()
    if kind == 'hotp':
        raise Refused('hotp')
    if kind != 'totp':
        raise Refused('not_otpauth')
    label_raw, _, query = rest.partition('?')
    params = _query(query)

    # The label is decoded whole ('+' stays '+' in a path), so ':' and '%3A' both
    # separate the issuer prefix from the account. An issuer parameter wins over
    # the prefix, and when the label starts with it, the rest is the account.
    label = unquote(label_raw)
    issuer = params.get('issuer', '').strip()
    if issuer and label.startswith(issuer + ':'):
        account = label[len(issuer) + 1:]
    elif ':' in label:
        prefix, account = label.split(':', 1)
        issuer = issuer or prefix.strip()
    else:
        account = label
    account = account.strip()

    secret_text = params.get('secret', '')
    if not secret_text.strip():
        raise Refused('no_secret')
    secret = base32_decode(secret_text)

    algorithm = params.get('algorithm', DEFAULTS['algorithm']).upper()
    if algorithm not in HASHES:
        raise Refused('algorithm')
    digits = _int_param(params['digits'], MIN_DIGITS, MAX_DIGITS, 'digits') if 'digits' in params else 6
    period = _int_param(params['period'], 1, MAX_PERIOD, 'period') if 'period' in params else 30
    return entry(issuer, account, secret, algorithm, digits, period)


# ── the canonical URI ─────────────────────────────────────────────────────────

def _enc(text):
    # Everything but RFC 3986 unreserved characters (A-Z a-z 0-9 - . _ ~), as UTF-8.
    return quote(text, safe='')


def canonical_uri(issuer, account, secret, algorithm='SHA1', digits=6, period=30):
    label = f'{_enc(issuer)}:{_enc(account)}' if issuer else _enc(account)
    query = [f'secret={secret}']
    if issuer:
        query.append(f'issuer={_enc(issuer)}')
    if algorithm != DEFAULTS['algorithm']:
        query.append(f'algorithm={algorithm}')
    if digits != DEFAULTS['digits']:
        query.append(f'digits={digits}')
    if period != DEFAULTS['period']:
        query.append(f'period={period}')
    return f'otpauth://totp/{label}?{"&".join(query)}'


# ── Google Authenticator's transfer format ────────────────────────────────────
#
# message MigrationPayload {
#   repeated OtpParameters otp_parameters = 1;
#   int32 version = 2; int32 batch_size = 3; int32 batch_index = 4; int32 batch_id = 5;
# }
# message OtpParameters {
#   bytes secret = 1; string name = 2; string issuer = 3;
#   Algorithm algorithm = 4;   // 0 unspecified, 1 SHA1, 2 SHA256, 3 SHA512, 4 MD5
#   DigitCount digits = 5;     // 0 unspecified, 1 six, 2 eight
#   OtpType type = 6;          // 0 unspecified, 1 HOTP, 2 TOTP
#   int64 counter = 7;
# }

GA_ALGORITHMS = {0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512'}
GA_DIGITS = {0: 6, 1: 6, 2: 8}


def _varint(data, i):
    result = shift = 0
    while True:
        if i >= len(data) or shift > 63:
            raise Refused('bad_data')
        byte = data[i]
        i += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result & 0xFFFFFFFFFFFFFFFF, i
        shift += 7


def _fields(data):
    """(number, value) for each field; value is an int or bytes. Unknown wire types refuse."""
    i = 0
    out = []
    while i < len(data):
        key, i = _varint(data, i)
        number, wire = key >> 3, key & 7
        if wire == 0:
            value, i = _varint(data, i)
        elif wire == 2:
            length, i = _varint(data, i)
            if i + length > len(data):
                raise Refused('bad_data')
            value, i = data[i:i + length], i + length
        elif wire == 1 and i + 8 <= len(data):
            value, i = None, i + 8
        elif wire == 5 and i + 4 <= len(data):
            value, i = None, i + 4
        else:
            raise Refused('bad_data')
        out.append((number, value))
    return out


def _int32(value):
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def _text(value):
    try:
        return value.decode('utf-8')
    except UnicodeDecodeError:
        raise Refused('bad_data')


def _ga_account(name, issuer):
    if issuer and name.startswith(issuer + ':'):
        return issuer, name[len(issuer) + 1:].strip()
    if not issuer and ':' in name:
        prefix, account = name.split(':', 1)
        return prefix.strip(), account.strip()
    return issuer, name.strip()


def _ga_data(text):
    """The data parameter: percent-decoded only ('+' is base64 here, a space was one),
    then base64 in either alphabet, padding optional."""
    query = text.strip().partition('?')[2]
    raw = None
    for pair in query.split('&'):
        name, _, value = pair.partition('=')
        if name.lower() == 'data':
            raw = unquote(value).replace(' ', '+')
            break
    if not raw:
        raise Refused('bad_data')
    raw = raw.replace('-', '+').replace('_', '/').rstrip('=')
    try:
        return base64.b64decode(raw + '=' * (-len(raw) % 4), validate=True)
    except ValueError:
        raise Refused('bad_data')


def read_migration(text):
    """A Google Authenticator transfer QR's text, as its batch and its codes."""
    if not text.strip().lower().startswith('otpauth-migration://'):
        raise Refused('not_migration')
    payload = _ga_data(text)
    batch = {'version': 0, 'batch_size': 1, 'batch_index': 0, 'batch_id': 0}
    codes, skipped = [], []
    for number, value in _fields(payload):
        if number == 1 and isinstance(value, bytes):
            p = {'secret': b'', 'name': '', 'issuer': '', 'algorithm': 0, 'digits': 0, 'type': 0}
            for n, v in _fields(value):
                if n == 1 and isinstance(v, bytes):
                    p['secret'] = v
                elif n == 2 and isinstance(v, bytes):
                    p['name'] = _text(v)
                elif n == 3 and isinstance(v, bytes):
                    p['issuer'] = _text(v)
                elif n in (4, 5, 6) and isinstance(v, int):
                    p[{4: 'algorithm', 5: 'digits', 6: 'type'}[n]] = v
            issuer, account = _ga_account(p['name'], p['issuer'].strip())
            reason = ('hotp' if p['type'] == 1
                      else 'no_secret' if not p['secret']
                      else 'algorithm' if p['algorithm'] not in GA_ALGORITHMS
                      else 'digits' if p['digits'] not in GA_DIGITS
                      else None)
            if reason:
                skipped.append({'issuer': issuer, 'account': account, 'reason': reason})
            else:
                codes.append(entry(issuer, account, p['secret'],
                                   GA_ALGORITHMS[p['algorithm']], GA_DIGITS[p['digits']], 30))
        elif number in (2, 3, 4, 5) and isinstance(value, int):
            batch[{2: 'version', 3: 'batch_size', 4: 'batch_index', 5: 'batch_id'}[number]] = _int32(value)
    if batch['batch_size'] < 1:
        batch['batch_size'] = 1
    return {**batch, 'codes': codes, 'skipped': skipped}


def write_migration(params, version=1, batch_size=1, batch_index=0, batch_id=0):
    """The protobuf for a list of OtpParameters dicts. Used to build vectors."""
    def varint(n):
        n &= 0xFFFFFFFFFFFFFFFF
        out = bytearray()
        while True:
            byte = n & 0x7F
            n >>= 7
            if n:
                out.append(byte | 0x80)
            else:
                out.append(byte)
                return bytes(out)

    def field(number, value):
        if isinstance(value, int):
            return varint(number << 3) + varint(value)
        return varint((number << 3) | 2) + varint(len(value)) + value

    body = b''
    for p in params:
        inner = field(1, p['secret']) + field(2, p['name'].encode()) + field(3, p['issuer'].encode())
        for number, key in ((4, 'algorithm'), (5, 'digits'), (6, 'type'), (7, 'counter')):
            if p.get(key):
                inner += field(number, p[key])
        body += field(1, inner)
    for number, value in ((2, version), (3, batch_size), (4, batch_index), (5, batch_id)):
        body += field(number, value)
    return body


# ── the record ────────────────────────────────────────────────────────────────

def rename(record, issuer, account):
    """The record with its code renamed. Every key a client does not know is kept."""
    e = parse(record['uri'])
    secret = base32_decode(e['secret'])
    renamed = entry(issuer.strip(), account.strip(), secret, e['algorithm'], e['digits'], e['period'])
    return {**record, 'uri': renamed['uri']}


def set_link(record, link):
    """The record with its link set, or removed when link is None or empty. Other keys kept."""
    out = {k: v for k, v in record.items() if k != 'link'}
    if isinstance(link, str) and link:
        out['link'] = link
    return out


def name_key(text):
    """ASCII letters (lowercased) and digits only. Everything else is dropped, so every
    client gives the same key whatever its own lowercasing does to non-ASCII text."""
    out = []
    for ch in text:
        if 'A' <= ch <= 'Z':
            out.append(chr(ord(ch) + 32))
        elif 'a' <= ch <= 'z' or '0' <= ch <= '9':
            out.append(ch)
    return ''.join(out)


def _ascii_lower(text):
    return ''.join(chr(ord(c) + 32) if 'A' <= c <= 'Z' else c for c in text)


def suggest_links(codes, passwords):
    """Pairs [{'code': uid, 'password': key}] of codes that look like they belong to a password.

    codes: {uid, issuer, account, link?}; passwords: {key, title, username, site}, where
    site is the registrable domain of the password's URL or ''."""
    keys = {}
    for p in passwords:
        site = p.get('site') or ''
        found = [name_key(p['title']), name_key(site), name_key(site.split('.', 1)[0])]
        keys[p['key']] = [k for k in found if k]
    linked = {c['link'] for c in codes if c.get('link') in keys}
    pairs = []
    for c in codes:
        if c.get('link') in keys:
            continue
        want = name_key(c['issuer'])
        if not want:
            continue
        found = [p for p in passwords
                 if p['key'] not in linked and want in keys[p['key']]]
        if len(found) > 1 and c['account']:
            account = _ascii_lower(c['account'])
            found = [p for p in found if _ascii_lower(p['username']) == account]
        if len(found) == 1:
            pairs.append((c['uid'], found[0]['key']))
    count = {}
    for _, key in pairs:
        count[key] = count.get(key, 0) + 1
    return [{'code': uid, 'password': key} for uid, key in pairs if count[key] == 1]


def same_code(a, b):
    """Two entries are the same code when their secrets are: an import skips it."""
    return a['secret'] == b['secret']
