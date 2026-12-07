// Runs app/static/js/ic-totp.js against tests/vectors/totp_v1.json, the table the iOS and
// Android codecs satisfy too, plus the Google Authenticator import aggregator.
// Invoked by tests/test_totp_js.py; also runnable directly:
//   node tests/js/totp.mjs
// Prints one line per check and exits non-zero on any failure.

import fs from 'fs';
import path from 'path';
import { createRequire } from 'module';
import { fileURLToPath } from 'url';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const T = require(path.join(here, '../../js/ic-totp.js'));
const V = JSON.parse(fs.readFileSync(path.join(here, '../../vectors/totp_v1.json')));

let failed = 0;
function check(name, actual, expected) {
    const a = JSON.stringify(actual);
    const e = JSON.stringify(expected);
    if (a === e) {
        console.log('PASS ' + name);
    } else {
        failed++;
        console.log(`FAIL ${name}: got ${a}, want ${e}`);
    }
}
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
// What a call gives: its value, or { reason } when it refuses
function outcome(fn) {
    try {
        return fn();
    } catch (e) {
        if (e instanceof T.Refused) return { reason: e.reason };
        throw e;
    }
}
const resultOrReason = (c) => ('reason' in c ? { reason: c.reason } : c.result);

check('reasons match the table', T.REASONS, V.reasons);

for (const [i, c] of V.codes.entries()) {
    const got = await T.code(T.base32Decode(c.secret), c.time, c.algorithm, c.digits, c.period);
    check(`code ${i} ${c.algorithm} t=${c.time}`, [got, T.remaining(c.time, c.period)], [c.code, c.remaining]);
}

for (const c of V.base32) {
    const got = outcome(() => {
        const bytes = T.base32Decode(c.text);
        return { bytes_hex: hex(bytes), canonical: T.base32Encode(bytes) };
    });
    check(`base32 ${JSON.stringify(c.text)}`, got, 'reason' in c ? { reason: c.reason } : { bytes_hex: c.bytes_hex, canonical: c.canonical });
}

for (const c of V.parse) {
    const got = outcome(() => T.parse(c.input));
    check(`parse ${JSON.stringify(c.input).slice(0, 70)}`, got, resultOrReason(c));
    if (c.result) {
        check(`parse round trip ${JSON.stringify(c.input).slice(0, 60)}`, T.parse(c.result.uri), c.result);
    }
}

for (const [i, c] of V.migration.entries()) {
    check(`migration ${i}`, outcome(() => T.readMigration(c.input)), resultOrReason(c));
}

for (const [i, c] of V.rename.entries()) {
    check(`rename ${i}`, T.rename(c.record, c.issuer, c.account), c.result);
}

// A record is renamed without touching the record it came from
{
    const c = V.rename[0];
    const before = JSON.stringify(c.record);
    T.rename(c.record, c.issuer, c.account);
    check('rename leaves its input alone', JSON.stringify(c.record), before);
}

check('same code when the secrets are', [
    T.sameCode({ secret: 'AAAA' }, { secret: 'AAAA', issuer: 'x' }), T.sameCode({ secret: 'AAAA' }, { secret: 'AAAB' })], [true, false]);

check('scan', [T.scan('JBSWY3DPEHPK3PXP').kind, T.scan(V.migration[0].input).kind, T.scan('otpauth://hotp/x?secret=JBSWY3DP'),
    T.scan('https://example.com')], ['code', 'googleExport', { kind: 'refused', reason: 'hotp' }, { kind: 'refused', reason: 'not_otpauth' }]);

// The import aggregator: the same QR twice, a refused text, two exports of one batch
{
    const first = V.migration[0];
    const agg = T.newImport();
    check('import: nothing scanned yet', [agg.progress(), agg.complete], ['No QR codes scanned yet.', false]);
    check('import: a refused text names its reason', agg.take('https://example.com'), 'not_migration');
    check('import: a good text is taken', agg.take(first.input), null);
    check('import: the same text again is ignored', [agg.take(first.input), agg.take('  ' + first.input + '\n')], [null, null]);
    // codes are unique by secret: Plain holds GitHub's secret and is left out
check('import: codes and skipped as read', [agg.codes, agg.skipped], [first.result.codes.filter((c, i, all) => all.findIndex((d) => d.secret === c.secret) === i), first.result.skipped]);
    check('import: counted once', [agg.scanned, agg.total, agg.complete, agg.progress()], [1, first.result.batch_size, true, 'Scanned 1 QR code.']);
}

// The clock: the server's offset only past 10 seconds (iOS TotpClock)
check('clock', [T.now(1764500000700, 0), T.now(1764500000700, 9), T.now(1764500000700, -45), T.now(1764500000700, 120)],
    [1764500000, 1764500000, 1764499955, 1764500120]);

// Screen text that has no table section
check('title and subtitle', [T.title({ issuer: '', account: '' }), T.subtitle({ issuer: '', account: 'x' })], ['Code', '']);
check('details', [T.details({ digits: 6, period: 30, algorithm: 'SHA1' }), T.details({ digits: 8, period: 60, algorithm: 'SHA256' })],
    ['6 digits, new every 30 seconds.', '8 digits, new every 60 seconds, SHA256.']);
check('no em dash or double hyphen in any text', [T.noDataKey, T.emptyBody, T.importSteps, T.exportWarning, ...T.REASONS.map(T.reason)]
    .some((s) => s.includes('—') || s.includes('--')), false);

if (failed) {
    console.log(`${failed} FAILED`);
    process.exit(1);
}
console.log('all passed');
