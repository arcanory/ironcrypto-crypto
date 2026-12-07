/*-----------------------------------------------------------------------------
 * Verification codes (PRJ-018): the codec, the Google Authenticator import and
 * the words the Codes screens say. The rules are tests/totp_reference.py's and
 * are pinned by tests/vectors/totp_v1.json (tests/js/totp.mjs runs this file
 * against it); the text is pinned by the totp_* sections of
 * tests/vectors/screen_text_v1.json, which the iOS app reads too.
 *
 * Pure Web Crypto, no DOM and no app globals, so it loads unchanged in Node.
 * Secrets and keys are Uint8Array; a record's secret is its base32 text.
 *---------------------------------------------------------------------------*/
var IcTotp = (function () {
    const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const HASHES = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
    const MIN_DIGITS = 6;
    const MAX_DIGITS = 8;
    const MAX_PERIOD = 300;
    // A key typed by hand must decode to at least 10 bytes (16 characters), so a stray
    // word is not taken for a key. A URI from a site's QR code is taken as it is.
    const MIN_BARE_KEY_BYTES = 10;
    const U64 = (1n << 64n) - 1n;

    class Refused extends Error {
        constructor(reason) {
            super(reason);
            this.name = 'Refused';
            this.reason = reason;
        }
    }

    // ---- base32 ------------------------------------------------------------

    function base32Decode(text) {
        const cleaned = String(text).replace(/[\s=-]/g, '').toUpperCase();
        if (!cleaned) throw new Refused('no_secret');
        const out = [];
        let value = 0;
        let bits = 0;
        for (const ch of cleaned) {
            const index = B32.indexOf(ch);
            if (ch.length !== 1 || index < 0) throw new Refused('bad_secret');
            value = (value << 5) | index;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out.push((value >> bits) & 0xFF);
                value &= (1 << bits) - 1;
            }
        }
        if (!out.length) throw new Refused('bad_secret');
        return Uint8Array.from(out);
    }

    function base32Encode(data) {
        let out = '';
        let value = 0;
        let bits = 0;
        for (const byte of data) {
            value = (value << 8) | byte;
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                out += B32[(value >> bits) & 31];
                value &= (1 << bits) - 1;
            }
        }
        if (bits) out += B32[(value << (5 - bits)) & 31];
        return out;
    }

    // ---- codes -------------------------------------------------------------

    // The code for unix time t (whole seconds), secret as bytes.
    async function code(secret, t, algorithm = 'SHA1', digits = 6, period = 30) {
        const counter = BigInt(Math.floor(t / period));
        const message = new Uint8Array(8);
        new DataView(message.buffer).setBigUint64(0, counter & U64);
        const key = await globalThis.crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: HASHES[algorithm] }, false, ['sign']);
        const mac = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, message));
        const offset = mac[mac.length - 1] & 0x0F;
        const number = new DataView(mac.buffer).getUint32(offset) & 0x7FFFFFFF;
        return String(number % (10 ** digits)).padStart(digits, '0');
    }

    // The code of a parsed entry at unix time t
    function codeFor(entry, t) {
        return code(base32Decode(entry.secret), t, entry.algorithm, entry.digits, entry.period);
    }

    // Seconds left in the window that holds t, 1 to period.
    function remaining(t, period = 30) {
        return period - (t % period);
    }

    // The unix time codes are made for, in whole seconds. offset is server time minus this
    // device's, from the last answer's Date header; it is good to a second or so, and a device on
    // network time is closer than that, so it is used only past 10 seconds (iOS TotpClock).
    const TRUSTED_SKEW = 10;
    function now(dateMs, offsetSeconds = 0) {
        const corrected = Math.abs(offsetSeconds) >= TRUSTED_SKEW ? dateMs + offsetSeconds * 1000 : dateMs;
        return Math.floor(corrected / 1000);
    }

    // ---- parsing -----------------------------------------------------------

    // Python's urllib.parse.unquote: runs of %XX are bytes read as UTF-8 (bad bytes replaced),
    // a % that starts no pair stays as it is.
    function unquote(text) {
        return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
            const bytes = new Uint8Array(run.length / 3);
            for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(run.substr(i * 3 + 1, 2), 16);
            return new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes);
        });
    }

    function partition(text, sep) {
        const i = text.indexOf(sep);
        return i < 0 ? [text, '', ''] : [text.slice(0, i), sep, text.slice(i + sep.length)];
    }

    function intParam(value, low, high, reason) {
        if (!/^[0-9]+$/.test(value)) throw new Refused(reason);
        const number = Number(value);
        if (!(number >= low && number <= high)) throw new Refused(reason);
        return number;
    }

    // Parameter names any case, first one wins, '+' is a space, then %XX.
    function query(text) {
        const params = new Map();
        for (const pair of text.split('&')) {
            if (!pair) continue;
            const [name, , value] = partition(pair, '=');
            const key = name.toLowerCase();
            if (!params.has(key)) params.set(key, unquote(value.replace(/\+/g, ' ')));
        }
        return params;
    }

    // Everything but RFC 3986 unreserved characters (A-Z a-z 0-9 - . _ ~), as UTF-8.
    // encodeURIComponent also leaves ! ' ( ) * alone.
    function enc(text) {
        const safe = text.toWellFormed ? text.toWellFormed() : text;
        return encodeURIComponent(safe).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
    }

    function canonicalUri(issuer, account, secret, algorithm = 'SHA1', digits = 6, period = 30) {
        const label = issuer ? enc(issuer) + ':' + enc(account) : enc(account);
        const parts = ['secret=' + secret];
        if (issuer) parts.push('issuer=' + enc(issuer));
        if (algorithm !== 'SHA1') parts.push('algorithm=' + algorithm);
        if (digits !== 6) parts.push('digits=' + digits);
        if (period !== 30) parts.push('period=' + period);
        return 'otpauth://totp/' + label + '?' + parts.join('&');
    }

    // A parsed code: what every client holds, with its canonical URI.
    function entry(issuer, account, secret, algorithm = 'SHA1', digits = 6, period = 30) {
        const canonicalSecret = base32Encode(secret);
        return {
            issuer, account,
            secret: canonicalSecret,
            algorithm, digits, period,
            uri: canonicalUri(issuer, account, canonicalSecret, algorithm, digits, period),
        };
    }

    // An otpauth://totp URI or a bare base32 key, as an entry. Throws Refused.
    function parse(text) {
        const s = String(text).trim();
        const lower = s.toLowerCase();
        if (lower.startsWith('otpauth-migration://')) throw new Refused('migration');
        if (!lower.startsWith('otpauth://')) {
            if (s.includes('://')) throw new Refused('not_otpauth');
            const secret = base32Decode(s);
            if (secret.length < MIN_BARE_KEY_BYTES) throw new Refused('bad_secret');
            return entry('', '', secret);
        }

        const afterScheme = partition(s.slice('otpauth://'.length), '#')[0];
        const [kindRaw, , rest] = partition(afterScheme, '/');
        const kind = kindRaw.toLowerCase();
        if (kind === 'hotp') throw new Refused('hotp');
        if (kind !== 'totp') throw new Refused('not_otpauth');
        const [labelRaw, , queryText] = partition(rest, '?');
        const params = query(queryText);

        // The label is decoded whole ('+' stays '+' in a path), so ':' and '%3A' both separate
        // the issuer prefix from the account. An issuer parameter wins over the prefix.
        const label = unquote(labelRaw);
        let issuer = (params.get('issuer') || '').trim();
        let account;
        if (issuer && label.startsWith(issuer + ':')) {
            account = label.slice(issuer.length + 1);
        } else if (label.includes(':')) {
            const [prefix, , tail] = partition(label, ':');
            account = tail;
            issuer = issuer || prefix.trim();
        } else {
            account = label;
        }
        account = account.trim();

        const secretText = params.get('secret') || '';
        if (!secretText.trim()) throw new Refused('no_secret');
        const secret = base32Decode(secretText);

        const algorithm = (params.has('algorithm') ? params.get('algorithm') : 'SHA1').toUpperCase();
        if (!(algorithm in HASHES)) throw new Refused('algorithm');
        const digits = params.has('digits') ? intParam(params.get('digits'), MIN_DIGITS, MAX_DIGITS, 'digits') : 6;
        const period = params.has('period') ? intParam(params.get('period'), 1, MAX_PERIOD, 'period') : 30;
        return entry(issuer, account, secret, algorithm, digits, period);
    }

    // What one scanned, picked or pasted text is: { kind: 'code', entry },
    // { kind: 'googleExport' } or { kind: 'refused', reason }.
    function scan(text) {
        try {
            return { kind: 'code', entry: parse(text) };
        } catch (e) {
            if (!(e instanceof Refused)) return { kind: 'refused', reason: 'not_otpauth' };
            return e.reason === 'migration' ? { kind: 'googleExport' } : { kind: 'refused', reason: e.reason };
        }
    }

    // ---- Google Authenticator's transfer format ------------------------------

    const GA_ALGORITHMS = { 0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512' };
    const GA_DIGITS = { 0: 6, 1: 6, 2: 8 };

    function varint(data, start) {
        let result = 0n;
        let shift = 0n;
        let i = start;
        for (;;) {
            if (i >= data.length || shift > 63n) throw new Refused('bad_data');
            const byte = data[i++];
            result |= BigInt(byte & 0x7F) << shift;
            if (!(byte & 0x80)) return [result & U64, i];
            shift += 7n;
        }
    }

    // [number, value] for each field; value is a BigInt, a Uint8Array or null.
    function fields(data) {
        const out = [];
        let i = 0;
        while (i < data.length) {
            let key;
            [key, i] = varint(data, i);
            const number = Number(key >> 3n);
            const wire = Number(key & 7n);
            let value;
            if (wire === 0) {
                [value, i] = varint(data, i);
            } else if (wire === 2) {
                let length;
                [length, i] = varint(data, i);
                if (BigInt(i) + length > BigInt(data.length)) throw new Refused('bad_data');
                value = data.slice(i, i + Number(length));
                i += Number(length);
            } else if (wire === 1 && i + 8 <= data.length) {
                value = null;
                i += 8;
            } else if (wire === 5 && i + 4 <= data.length) {
                value = null;
                i += 4;
            } else {
                throw new Refused('bad_data');
            }
            out.push([number, value]);
        }
        return out;
    }

    function textOf(bytes) {
        try {
            return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
        } catch (e) {
            throw new Refused('bad_data');
        }
    }

    function gaAccount(name, issuer) {
        if (issuer && name.startsWith(issuer + ':')) return [issuer, name.slice(issuer.length + 1).trim()];
        if (!issuer && name.includes(':')) {
            const [prefix, , account] = partition(name, ':');
            return [prefix.trim(), account.trim()];
        }
        return [issuer, name.trim()];
    }

    // The data parameter: percent-decoded only ('+' is base64 here, a space was one), then
    // base64 in either alphabet, padding optional.
    function gaData(text) {
        let raw = null;
        for (const pair of partition(text.trim(), '?')[2].split('&')) {
            const [name, , value] = partition(pair, '=');
            if (name.toLowerCase() === 'data') {
                raw = unquote(value).replace(/ /g, '+');
                break;
            }
        }
        if (!raw) throw new Refused('bad_data');
        raw = raw.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
        if (!/^[A-Za-z0-9+/]*$/.test(raw) || raw.length % 4 === 1) throw new Refused('bad_data');
        const bin = atob(raw + '='.repeat((4 - (raw.length % 4)) % 4));
        return Uint8Array.from(bin, (c) => c.charCodeAt(0));
    }

    // A Google Authenticator transfer QR's text, as its batch and its codes.
    function readMigration(text) {
        if (!String(text).trim().toLowerCase().startsWith('otpauth-migration://')) throw new Refused('not_migration');
        const payload = gaData(String(text));
        const batch = { version: 0, batch_size: 1, batch_index: 0, batch_id: 0 };
        const codes = [];
        const skipped = [];
        const names = { 2: 'version', 3: 'batch_size', 4: 'batch_index', 5: 'batch_id' };
        for (const [number, value] of fields(payload)) {
            if (number === 1 && value instanceof Uint8Array) {
                const p = { secret: new Uint8Array(0), name: '', issuer: '', algorithm: 0, digits: 0, type: 0 };
                for (const [n, v] of fields(value)) {
                    if (n === 1 && v instanceof Uint8Array) p.secret = v;
                    else if (n === 2 && v instanceof Uint8Array) p.name = textOf(v);
                    else if (n === 3 && v instanceof Uint8Array) p.issuer = textOf(v);
                    else if ((n === 4 || n === 5 || n === 6) && typeof v === 'bigint') p[{ 4: 'algorithm', 5: 'digits', 6: 'type' }[n]] = Number(v);
                }
                const [issuer, account] = gaAccount(p.name, p.issuer.trim());
                const reason = p.type === 1 ? 'hotp'
                    : !p.secret.length ? 'no_secret'
                    : !(p.algorithm in GA_ALGORITHMS) ? 'algorithm'
                    : !(p.digits in GA_DIGITS) ? 'digits'
                    : null;
                if (reason) skipped.push({ issuer, account, reason });
                else codes.push(entry(issuer, account, p.secret, GA_ALGORITHMS[p.algorithm], GA_DIGITS[p.digits], 30));
            } else if (names[number] && typeof value === 'bigint') {
                batch[names[number]] = Number(BigInt.asIntN(32, value));
            }
        }
        if (batch.batch_size < 1) batch.batch_size = 1;
        return { ...batch, codes, skipped };
    }

    // ---- the record ----------------------------------------------------------

    // The record with its code renamed. Every key this client does not know is kept.
    function rename(record, issuer, account) {
        const e = parse(record.uri);
        const renamed = entry(String(issuer).trim(), String(account).trim(), base32Decode(e.secret), e.algorithm, e.digits, e.period);
        return { ...record, uri: renamed.uri };
    }

    // Two entries are the same code when their secrets are: an import skips it.
    function sameCode(a, b) {
        return a.secret === b.secret;
    }

    // The decrypted e_data of a new code: {"v":1,"uid","uri","createdAt","link"?}
    function newRecord(e, link, nowSeconds) {
        const record = {
            v: 1,
            uid: globalThis.crypto.randomUUID().toUpperCase(),
            uri: e.uri,
            createdAt: Math.floor(nowSeconds === undefined ? Date.now() / 1000 : nowSeconds),
        };
        if (link) record.link = link;
        return record;
    }

    // ---- the Google Authenticator import -------------------------------------

    // The QR codes of one or more exports, gathered as they are read. Like iOS TotpImport.
    function newImport() {
        const codes = [];
        const skipped = [];
        const batches = new Map();   // batch id -> { size, indices: Set }
        const seen = new Set();

        const self = {
            codes, skipped,
            get scanned() { let n = 0; for (const b of batches.values()) n += b.indices.size; return n; },
            get total() { let n = 0; for (const b of batches.values()) n += b.size; return n; },
            get complete() { return self.total > 0 && self.scanned >= self.total; },
            progress() { return progress(self.scanned, self.total); },
            // One QR code's text. A text already taken is ignored. Returns the reason when it is refused.
            take(text) {
                const key = String(text).trim();
                if (seen.has(key)) return null;
                let batch;
                try {
                    batch = readMigration(key);
                } catch (e) {
                    return e instanceof Refused ? e.reason : 'bad_data';
                }
                seen.add(key);
                const held = batches.get(batch.batch_id) || { size: batch.batch_size, indices: new Set() };
                // The same QR code written another way: already counted.
                if (held.indices.has(batch.batch_index)) return null;
                held.indices.add(batch.batch_index);
                held.size = Math.max(held.size, batch.batch_size);
                batches.set(batch.batch_id, held);
                for (const c of batch.codes) {
                    if (!codes.some((have) => sameCode(have, c))) codes.push(c);
                }
                skipped.push(...batch.skipped);
                return null;
            },
        };
        return self;
    }

    // ---- what the screens say (TotpScreenText.swift) ---------------------------

    // The row's main line: the issuer, else the account, else "Code".
    function title(e) {
        return e.issuer || e.account || 'Code';
    }

    // The row's second line: the account when the issuer is the title.
    function subtitle(e) {
        return e.issuer ? e.account : '';
    }

    // A code grouped for reading: 123 456, 1234 5678, 123 4567.
    function grouped(text) {
        if (text.length <= 4) return text;
        const split = Math.floor(text.length / 2);
        return text.slice(0, split) + ' ' + text.slice(split);
    }

    // A setup key in groups of four, for reading it out: JBSW Y3DP EHPK 3PXP.
    function grouped4(key) {
        return (key.match(/.{1,4}/g) || []).join(' ');
    }

    // How a code is made: "6 digits, new every 30 seconds."
    function details(e) {
        return e.digits + ' digits, new every ' + e.period + ' seconds' + (e.algorithm !== 'SHA1' ? ', ' + e.algorithm : '') + '.';
    }

    const REASON_TEXT = {
        not_otpauth: 'This QR code does not set up a verification code.',
        migration: 'This is a Google Authenticator export. Use Import from Google Authenticator to bring in its codes.',
        hotp: 'This is a counter-based code, which IronCrypto does not support. Choose an authenticator app code on the site instead.',
        no_secret: 'No setup key was found.',
        bad_secret: 'That setup key is not valid. Check it and try again.',
        algorithm: 'This code uses an algorithm IronCrypto does not support.',
        digits: 'This code has a number of digits IronCrypto does not support.',
        period: 'This code changes on a schedule IronCrypto does not support.',
        not_migration: "This is not a Google Authenticator export. Use Add Code for a site's QR code.",
        bad_data: 'This Google Authenticator QR code could not be read. Scan it again.',
    };
    const SKIPPED_TEXT = {
        hotp: 'Counter-based, not supported',
        algorithm: 'Algorithm not supported',
        digits: 'Digits not supported',
        no_secret: 'No setup key',
    };

    function reason(r) {
        return REASON_TEXT[r] || REASON_TEXT.not_otpauth;
    }

    // The short line beside a code an import leaves out.
    function skipped(r) {
        return SKIPPED_TEXT[r] || 'Cannot be read';
    }

    // How far a multi-QR export has been read. total is the sum of the batch sizes of the
    // exports seen, scanned the distinct QR codes read.
    function progress(scanned, total) {
        if (scanned === 0) return 'No QR codes scanned yet.';
        if (total <= 1) return 'Scanned 1 QR code.';
        return 'Scanned ' + scanned + ' of ' + total + ' QR codes.';
    }

    function importButton(count) {
        return count === 1 ? 'Import 1 Code' : 'Import ' + count + ' Codes';
    }

    // Said once an import is done.
    function imported(added, duplicates, skippedCount) {
        const parts = [added === 0 ? 'No new codes to import.' : added === 1 ? 'Imported 1 code.' : 'Imported ' + added + ' codes.'];
        if (duplicates > 0) parts.push(duplicates === 1 ? '1 was already in IronCrypto.' : duplicates + ' were already in IronCrypto.');
        if (skippedCount > 0) parts.push(skippedCount === 1 ? '1 could not be imported.' : skippedCount + ' could not be imported.');
        return parts.join(' ');
    }

    function deletePrompt(e) {
        return {
            title: 'Delete ' + title(e) + '?',
            body: 'IronCrypto will stop showing this code on all your devices. Make sure you can still sign in to the site another way.',
        };
    }

    function unreadable(count) {
        return count === 1 ? '1 code could not be opened on this device.' : count + ' codes could not be opened on this device.';
    }

    return {
        Refused, REASONS: Object.keys(REASON_TEXT), MAX_PERIOD, BATCH_SIZE: 100,
        base32Decode, base32Encode, code, codeFor, remaining, now,
        parse, scan, canonicalUri, entry, readMigration, rename, sameCode, newRecord, newImport,
        title, subtitle, grouped, grouped4, details, reason, skipped, progress, importButton, imported, deletePrompt, unreadable,
        refusalTitle: "Can't Use This Code",
        importTitle: 'Import from Google Authenticator',
        importSteps: 'In Google Authenticator, open the menu, choose Transfer codes, then Export codes. Choose screenshots of each QR code it shows.',
        alreadyHere: 'Already in IronCrypto',
        emptyTitle: 'No Codes Yet',
        emptyBody: 'Keep the sign-in codes for your other sites here, encrypted and synced with your vault.',
        copied: 'Code copied',
        noDataKey: "Codes need your vault's data key. Lock IronCrypto and unlock it with your master password.",
        noQRInImage: 'No QR code was found in this image.',
        exportWarning: 'The file holds the setup key of every code in plain text. Anyone who gets it can make your codes. Store it somewhere safe and delete it once you are done.',
    };
})();

if (typeof module !== 'undefined') module.exports = IcTotp;
