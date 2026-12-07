// Runs app/static/js/ic-contacts.js against an in-memory server.
// Invoked by tests/test_contacts_js.py; also runnable directly:
//   node tests/js/contacts.mjs
// Prints one line per check and exits non-zero on any failure.

import path from 'path';
import { createRequire } from 'module';
import { fileURLToPath } from 'url';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const I = require(path.join(here, '../../js/ic-identity.js'));
const C = require(path.join(here, '../../js/ic-contacts.js'));

let failed = 0;
async function check(name, fn) {
    try {
        const ok = await fn();
        if (ok !== true) throw new Error('returned ' + JSON.stringify(ok));
        console.log('PASS ' + name);
    } catch (err) {
        failed++;
        console.log('FAIL ' + name + ': ' + err.message);
    }
}
async function rejectsWith(cls, fn) {
    try { await fn(); return false; } catch (err) { return err instanceof cls; }
}

// The server as setcontacts/getcontacts behave: compare-and-set on version.
function fakeServer() {
    const s = { stored: { e_data: null, version: 0 } };
    s.api = {
        get: async () => ({ ...s.stored }),
        set: async (e_data, version) => {
            if (version !== s.stored.version + 1) return { conflict: { ...s.stored } };
            s.stored = { e_data, version };
            return { ok: true };
        },
    };
    return s;
}
function fakeFloor() {
    let v = 0;
    return { get: () => v, set: (n) => { v = n; } };
}

const dek = globalThis.crypto.getRandomValues(new Uint8Array(32));
async function person(accountKey, pubKey) {
    const { upload } = await I.create(dek);
    return { key: accountKey, username: 'bob', pub_key: pubKey || 'rsa-' + accountKey, ...upload };
}
const bob = await person('acc-bob');

// ── observe ──────────────────────────────────────────────────────────────────

await check('first sight is new, with a security code', async () => {
    const o = await C.observe(C.empty(), bob);
    return o.status === 'new' && o.key === 'id:' + bob.identity_id && /^([0-9a-f]{4} ){7}[0-9a-f]{4}$/.test(o.code);
});

const pinned = { v: 1, version: 1, contacts: {} };
C.applier(await C.observe(C.empty(), bob, 1000))(pinned.contacts);

await check('same keys are same, first_seen kept', async () => {
    const o = await C.observe(pinned, bob, 2000);
    return o.status === 'same' && o.entry.first_seen === 1000;
});
await check('identity keys swapped by the server are a change', async () => {
    const mallory = await person('acc-bob', bob.pub_key);
    const o = await C.observe(pinned, { ...mallory, identity_id: bob.identity_id });
    return o.status === 'invalid' || o.status === 'changed';
});
await check('a new identity id for a known account is a change, not a stranger', async () => {
    const mallory = await person('acc-bob', bob.pub_key);
    const o = await C.observe(pinned, mallory);
    return o.status === 'changed' && o.oldKey === 'id:' + bob.identity_id;
});
await check('RSA key swapped with identity unchanged is a change', async () =>
    (await C.observe(pinned, { ...bob, pub_key: 'rsa-attacker' })).status === 'changed');
await check('identity removed from a pinned contact is a change', async () => {
    const { identity_id, identity_pub, identity_sig, ...rsaOnly } = bob;
    return (await C.observe(pinned, rsaOnly)).status === 'changed';
});
await check('a bad self-signature is invalid', async () => {
    const other = await person('x');
    return (await C.observe(pinned, { ...bob, identity_sig: other.identity_sig })).status === 'invalid';
});
await check('account migration (same identity, new account key) is an update', async () => {
    const o = await C.observe(pinned, { ...bob, key: 'acc-bob-migrated' });
    return o.status === 'updated' && o.entry.account_key === 'acc-bob-migrated' && o.entry.first_seen === 1000;
});

await check('identity appearing for an RSA-only pin is an update, rekeyed to id:', async () => {
    const { identity_id, identity_pub, identity_sig, ...rsaOnly } = bob;
    const list = { v: 1, version: 1, contacts: {} };
    const first = await C.observe(C.empty(), rsaOnly, 500);
    if (first.status !== 'new' || first.key !== 'acc:acc-bob' || first.code !== null) return 'rsa-only first sight';
    C.applier(first)(list.contacts);
    const o = await C.observe(list, bob, 600);
    C.applier(o)(list.contacts);
    return o.status === 'updated' && Object.keys(list.contacts).join() === 'id:' + bob.identity_id
        && list.contacts['id:' + bob.identity_id].first_seen === 500;
});
await check('accepting a change keeps first_seen and marks the change', async () => {
    const o = await C.observe(pinned, { ...bob, pub_key: 'rsa-new' }, 3000);
    const list = JSON.parse(JSON.stringify(pinned));
    C.applier(o)(list.contacts);
    const e = list.contacts['id:' + bob.identity_id];
    return e.first_seen === 1000 && e.key_changed_at === 3000 && e.verified === false
        && (await C.observe(list, { ...bob, pub_key: 'rsa-new' })).status === 'same';
});

// ── pins from connect links (IC-018) ─────────────────────────────────────────

await check('a connect pin refuses a key change the user was not warned of', async () => {
    const mallory = await person('acc-bob', bob.pub_key);
    const seen = await C.observe(pinned, mallory);
    const accepted = C.verified(seen, true);
    return seen.status === 'changed' && C.verified(seen, false) === null
        && accepted.entry.verified === true && accepted.oldKey === 'id:' + bob.identity_id
        && seen.entry.verified === false;  // the observation itself is left as it was
});
await check('a connect pin verifies known and new keys', async () => {
    const known = C.verified(await C.observe(pinned, bob), false);
    const stranger = C.verified(await C.observe(pinned, await person('acc-new')), false);
    return known.entry.verified === true && stranger.status === 'new' && stranger.entry.verified === true;
});
await check('a connect pin never records keys with a bad signature', async () => {
    const other = await person('x');
    return C.verified(await C.observe(pinned, { ...bob, identity_sig: other.identity_sig }), true) === null;
});

// ── senders of signed shares (IC-029 to IC-031) ──────────────────────────────

const verifiedPin = JSON.parse(JSON.stringify(pinned));
verifiedPin.contacts['id:' + bob.identity_id].verified = true;

await check('a sender without identity_sig is invalid, where observe would pin no keys', async () => {
    const { identity_sig, ...unsigned } = bob;
    return (await C.observeSender(pinned, unsigned)).status === 'invalid'
        && (await C.observeSender(C.empty(), unsigned)).status === 'invalid'
        && (await C.observe(C.empty(), unsigned)).entry.identity_id === null;
});
await check('a sender with a bad self-signature is invalid', async () => {
    const other = await person('x');
    return (await C.observeSender(pinned, { ...bob, identity_sig: other.identity_sig })).status === 'invalid';
});
await check('a sender whose keys verify comes back with them', async () => {
    const o = await C.observeSender(pinned, bob);
    return o.status === 'same' && I.hex(o.keys.identityId) === bob.identity_id;
});
await check('signed share trust follows the pin', async () =>
    C.signedShareTrust(await C.observeSender(verifiedPin, bob)) === 'verified'
        && C.signedShareTrust(await C.observeSender(pinned, bob)) === 'unverified'
        && C.signedShareTrust(await C.observeSender(C.empty(), bob)) === 'unverified');
await check('a new RSA key alone keeps a signed share\'s trust', async () => {
    const o = await C.observeSender(verifiedPin, { ...bob, pub_key: 'rsa-new' });
    return o.status === 'changed' && C.signedShareTrust(o) === 'verified'
        && C.signedShareTrust(await C.observeSender(pinned, { ...bob, pub_key: 'rsa-new' })) === 'unverified';
});
await check('other identity keys for the sender are a key change, verified or not', async () => {
    const mallory = await person('acc-bob', bob.pub_key);
    return C.signedShareTrust(await C.observeSender(verifiedPin, mallory)) === 'changed'
        && C.signedShareTrust(await C.observeSender(pinned, mallory)) === 'changed';
});
await check('accepting a key change matches only shares signed by the same keys', async () => {
    const mallory = await person('acc-bob', bob.pub_key);
    const eve = await person('acc-bob', bob.pub_key);
    const accepted = (await C.observeSender(pinned, mallory)).entry;
    return C.sameSigner((await C.observeSender(pinned, mallory)).entry, accepted)
        && !C.sameSigner((await C.observeSender(pinned, eve)).entry, accepted)
        && !C.sameSigner({ ...accepted, account_key: 'acc-carol' }, accepted)
        && C.sameSigner({ ...accepted, rsa_sha256: 'other' }, accepted);
});
await check('a pin without identity keys is nobody\'s signer', async () => {
    const { identity_id, identity_pub, identity_sig, ...rsaOnly } = bob;
    const e = (await C.observe(C.empty(), rsaOnly)).entry;
    return !C.sameSigner(e, e) && !C.sameSigner(null, e);
});

// ── load and save ────────────────────────────────────────────────────────────

await check('no list on server and none seen: empty', async () => {
    const s = fakeServer();
    return (await C.load(dek, s.api, fakeFloor())).version === 0;
});
await check('save writes version + 1 and raises the floor', async () => {
    const s = fakeServer(), floor = fakeFloor();
    let list = await C.load(dek, s.api, floor);
    list = await C.save(dek, s.api, floor, list, C.applier(await C.observe(list, bob)));
    return list.version === 1 && s.stored.version === 1 && floor.get() === 1
        && Object.keys((await C.load(dek, s.api, floor)).contacts).length === 1;
});
await check('a list deleted by the server after this device saw one is refused', async () => {
    const s = fakeServer(), floor = fakeFloor();
    await C.save(dek, s.api, floor, await C.load(dek, s.api, floor), C.applier(await C.observe(C.empty(), bob)));
    s.stored = { e_data: null, version: 0 };
    return rejectsWith(C.ContactsRollback, () => C.load(dek, s.api, floor));
});
await check('an older list replayed by the server is refused', async () => {
    const s = fakeServer(), floor = fakeFloor();
    let list = await C.save(dek, s.api, floor, await C.load(dek, s.api, floor), () => {});
    const old = { ...s.stored };
    await C.save(dek, s.api, floor, list, C.applier(await C.observe(list, bob)));
    s.stored = old;
    return rejectsWith(C.ContactsRollback, () => C.load(dek, s.api, floor));
});
await check('an old blob served under a new version number is refused', async () => {
    const s = fakeServer(), floor = fakeFloor();
    let list = await C.save(dek, s.api, floor, await C.load(dek, s.api, floor), () => {});
    const oldBlob = s.stored.e_data;
    await C.save(dek, s.api, floor, list, () => {});
    s.stored = { e_data: oldBlob, version: 2 };
    return rejectsWith(C.ContactsRollback, () => C.load(dek, s.api, floor));
});
await check('a list under another DEK does not open', async () => {
    const s = fakeServer();
    await C.save(dek, s.api, fakeFloor(), C.empty(), () => {});
    const other = globalThis.crypto.getRandomValues(new Uint8Array(32));
    try { await C.load(other, s.api, fakeFloor()); return false; } catch { return true; }
});
await check('two devices writing: the second merges instead of overwriting', async () => {
    const s = fakeServer();
    const floorA = fakeFloor(), floorB = fakeFloor();
    const a = await C.load(dek, s.api, floorA);
    const b = await C.load(dek, s.api, floorB);
    const carol = await person('acc-carol');
    await C.save(dek, s.api, floorA, a, C.applier(await C.observe(a, bob)));
    await C.save(dek, s.api, floorB, b, C.applier(await C.observe(b, carol)));
    const final = await C.load(dek, s.api, fakeFloor());
    return final.version === 2 && Object.keys(final.contacts).length === 2;
});

// ── the vector the iOS and Android tests open ────────────────────────────────

await check('contacts_v1.json opens and matches a fresh observation', async () => {
    const fs = await import('fs');
    const V = JSON.parse(fs.readFileSync(path.join(here, '../../vectors/contacts_v1.json')));
    const vdek = I.fromHex(V.dek);
    const list = await C.load(vdek, { get: async () => ({ e_data: V.e_data, version: V.version }) }, fakeFloor());
    const o = await C.observe(C.empty(), V.recipient, 1700000000);
    return JSON.stringify(list.contacts[V.expected_key]) === JSON.stringify(V.expected_entry)
        && o.key === V.expected_key && o.code === V.expected_code
        && JSON.stringify(o.entry) === JSON.stringify(V.expected_entry);
});

process.exit(failed ? 1 : 0);
