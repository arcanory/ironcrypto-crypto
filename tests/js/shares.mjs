// Runs app/static/js/ic-shares.js against tests/vectors/share_v2.json, through a
// share between two fresh accounts, and against the swaps a server could try.
// Invoked by tests/test_identity_js.py; also runnable directly:
//   node tests/js/shares.mjs
// Prints one line per check and exits non-zero on any failure.
//   node tests/js/shares.mjs --emit-share
// prints a fresh share and both identities as JSON, for the server to check.

import fs from 'fs';
import path from 'path';
import { createRequire } from 'module';
import { fileURLToPath } from 'url';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const I = require(path.join(here, '../../js/ic-identity.js'));
const S = require(path.join(here, '../../js/ic-shares.js'));
const V = JSON.parse(fs.readFileSync(path.join(here, '../../vectors/share_v2.json')));
const IDENT = JSON.parse(fs.readFileSync(path.join(here, '../../vectors/identity_v1.json'))).identity;

const subtle = globalThis.crypto.subtle;

async function gcmOpen(key, b64) {
    const bytes = I.fromB64(b64);
    const k = await subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']);
    return new TextDecoder().decode(await subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12) }, k, bytes.slice(12)));
}

async function gcmSeal(key, text) {
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const k = await subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, k, new TextEncoder().encode(text)));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv);
    out.set(ct, 12);
    return I.b64(out);
}

async function freshAccount() {
    const dek = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const made = await I.create(dek);
    return { own: made.identity, upload: made.upload };
}

async function freshShare(alice, bob) {
    const shareKey = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const row = {};
    for (const [name, text] of [['e_title', 'Bank'], ['e_url', 'https://bank.example'], ['e_username', 'alice'],
        ['e_pwd', 's3cret'], ['e_notes', '']]) {
        row[name] = await gcmSeal(shareKey, text);
    }
    Object.assign(row, await S.make(S.KIND_PASSWORD, alice.own, bob.own, shareKey, await S.passwordItemHash(row)));
    return { row, shareKey };
}

if (process.argv.includes('--emit-share')) {
    const alice = await freshAccount();
    const bob = await freshAccount();
    const { row } = await freshShare(alice, bob);
    console.log(JSON.stringify({ sender: alice.upload, recipient: bob.upload, share: row }));
    process.exit(0);
}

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
async function refused(fn) {
    try { await fn(); return false; } catch (err) { return err instanceof S.ShareRefused; }
}

// --- Vectors ---

const senderKeys = { identityId: I.fromHex(V.sender.identity_id), sigPub: I.fromHex(V.sender.sig_pub) };
const senderOwn = {
    identityId: I.fromHex(IDENT.identity_id),
    sigD: I.fromHex(IDENT.sig_private_scalar), sigPub: I.fromHex(IDENT.sig_pub),
    encD: I.fromHex(IDENT.enc_private_scalar), encPub: I.fromHex(IDENT.enc_pub),
};
const recipientOwn = {
    identityId: I.fromHex(V.recipient.identity_id),
    encD: I.fromHex(V.recipient.enc_private_scalar), encPub: I.fromHex(V.recipient.enc_pub),
};
const recipientKeys = { identityId: recipientOwn.identityId, encPub: recipientOwn.encPub };

function vectorRow(share) {
    return {
        ...share.fields, share_v: 2, share_id: share.share_id, sent_at: V.sent_at,
        e_share_key: share.e_share_key_b64, share_sig: share.share_sig_b64,
        from_identity_id: V.sender.identity_id, to_identity_id: V.recipient.identity_id,
        file_sha256: share.file_sha256,
        e_data: share.e_data,
    };
}

for (const kind of ['password', 'document']) {
    const share = V[kind];
    const row = vectorRow(share);

    await check(`${kind}: context`, async () =>
        I.hex(S.context(kind, I.fromHex(share.share_id), V.sent_at, senderKeys.identityId, recipientKeys.identityId)) === share.context);

    await check(`${kind}: item hash`, async () => I.hex(await S.rowItemHash(kind, row)) === share.item_hash);

    await check(`${kind}: sender reproduces the seal, and its signature verifies`, async () => {
        const made = await S.make(kind, senderOwn, recipientKeys, I.fromHex(share.share_key), I.fromHex(share.item_hash), {
            shareId: I.fromHex(share.share_id), sentAt: V.sent_at,
            seal: { ephD: I.fromHex(share.ephemeral_private_scalar), ephPub: I.fromHex(share.ephemeral_pub), iv: I.fromHex(share.seal_iv) },
        });
        if (made.e_share_key !== share.e_share_key_b64) return 'seal differs';
        return I.verifyRaw(senderKeys.sigPub, I.fromHex(share.signed_message), I.fromB64(made.share_sig));
    });

    await check(`${kind}: recipient opens it and reads every field`, async () => {
        const key = await S.open(kind, row, recipientOwn, senderKeys, await S.rowItemHash(kind, row));
        if (I.hex(key) !== share.share_key) return 'wrong share key';
        for (const [name, text] of Object.entries(share.plaintext)) {
            if (await gcmOpen(key, share.fields[name]) !== text) return 'field ' + name;
        }
        return true;
    });
}

// An item share (PRJ-030): its hash covers e_data, the item's JSON under the share key
{
    const share = V.item;
    const row = vectorRow(share);
    await check('item: context', async () =>
        I.hex(S.context('item', I.fromHex(share.share_id), V.sent_at, senderKeys.identityId, recipientKeys.identityId)) === share.context);
    await check('item: item hash', async () => I.hex(await S.rowItemHash('item', row)) === share.item_hash
        && I.hex(await S.itemShareHash(share.e_data)) === share.item_hash);
    await check('item: sender reproduces the seal, and its signature verifies', async () => {
        const made = await S.make('item', senderOwn, recipientKeys, I.fromHex(share.share_key), I.fromHex(share.item_hash), {
            shareId: I.fromHex(share.share_id), sentAt: V.sent_at,
            seal: { ephD: I.fromHex(share.ephemeral_private_scalar), ephPub: I.fromHex(share.ephemeral_pub), iv: I.fromHex(share.seal_iv) },
        });
        if (made.e_share_key !== share.e_share_key_b64) return 'seal differs';
        return I.verifyRaw(senderKeys.sigPub, I.fromHex(share.signed_message), I.fromB64(made.share_sig));
    });
    await check('item: recipient opens it and reads the item', async () => {
        const key = await S.open('item', row, recipientOwn, senderKeys, await S.rowItemHash('item', row));
        if (I.hex(key) !== share.share_key) return 'wrong share key';
        return await gcmOpen(key, share.e_data) === share.plaintext;
    });
    await check('item: refused as a password share', () => refused(async () =>
        S.open('password', row, recipientOwn, senderKeys, I.fromHex(share.item_hash))));
    await check('item: a swapped e_data is refused', () => refused(async () => {
        const swapped = { ...row, e_data: V.password.fields.e_pwd };
        await S.open('item', swapped, recipientOwn, senderKeys, await S.rowItemHash('item', swapped));
    }));
    await check('the no-keys offer for an item', async () =>
        S.noKeysOffer('Bob', 'item').startsWith('Bob needs the latest version of IronCrypto to receive shared cards, keys and notes.'));
}

await check('document: the downloaded file is checked', async () => {
    const row = vectorRow(V.document);
    await S.checkFile(row, I.fromHex(V.document.file_ciphertext));
    return refused(() => S.checkFile(row, new Uint8Array([1, 2, 3])));
});

for (const t of V.tampered) {
    await check('refused: ' + t.name, () => refused(async () => {
        const kind = t.kind || 'password';
        const row = {
            ...vectorRow(V.password), ...(t.fields || {}),
            ...(t.e_share_key_b64 ? { e_share_key: t.e_share_key_b64 } : {}),
            ...(t.sent_at ? { sent_at: t.sent_at } : {}),
            ...(t.share_id ? { share_id: t.share_id } : {}),
        };
        const own = t.recipient_identity_id
            ? { ...recipientOwn, identityId: I.fromHex(t.recipient_identity_id) } : recipientOwn;
        if (t.recipient_identity_id) row.to_identity_id = t.recipient_identity_id;
        const sender = t.sender_identity_id
            ? { identityId: I.fromHex(t.sender_identity_id), sigPub: I.fromHex(t.sender_sig_pub) } : senderKeys;
        if (t.sender_identity_id) row.from_identity_id = t.sender_identity_id;
        const itemHash = kind === 'password' ? await S.passwordItemHash(row) : I.fromHex(V.password.item_hash);
        await S.open(kind, row, own, sender, itemHash);
    }));
}

// --- Fresh accounts ---

const alice = await freshAccount();
const bob = await freshAccount();
const carol = await freshAccount();
const { row, shareKey } = await freshShare(alice, bob);
const aliceKeys = { identityId: alice.own.identityId, sigPub: alice.own.sigPub };

await check('round trip between fresh accounts', async () => {
    const key = await S.open('password', row, bob.own, aliceKeys, await S.passwordItemHash(row));
    return I.hex(key) === I.hex(shareKey) && await gcmOpen(key, row.e_pwd) === 's3cret';
});

await check('server swaps the password field: refused', () => refused(async () => {
    const swapped = { ...row, e_pwd: await gcmSeal(shareKey, 'phished') };
    await S.open('password', swapped, bob.own, aliceKeys, await S.passwordItemHash(swapped));
}));

await check('server reseals a key of its own: refused', () => refused(async () => {
    const ctx = S.context('password', I.fromHex(row.share_id), row.sent_at, alice.own.identityId, bob.own.identityId);
    const forged = { ...row, e_share_key: I.b64(await I.seal(bob.own.encPub, new Uint8Array(32), ctx)) };
    await S.open('password', forged, bob.own, aliceKeys, await S.passwordItemHash(forged));
}));

await check('server forwards it to someone else: refused', () => refused(async () =>
    S.open('password', row, carol.own, aliceKeys, await S.passwordItemHash(row))));

await check('server claims carol sent it: refused', () => refused(async () =>
    S.open('password', row, bob.own, { identityId: carol.own.identityId, sigPub: carol.own.sigPub }, await S.passwordItemHash(row))));

await check('carol signs a share in alice\'s name: refused', () => refused(async () => {
    const forged = { ...row, ...(await S.make('password', { ...carol.own, identityId: alice.own.identityId }, bob.own,
        shareKey, await S.passwordItemHash(row))) };
    await S.open('password', forged, bob.own, aliceKeys, await S.passwordItemHash(forged));
}));

await check('garbage fields: refused, not thrown as something else', () => refused(async () =>
    S.open('password', { ...row, share_sig: 'not base64!' }, bob.own, aliceKeys, await S.passwordItemHash(row))));

// --- The recipient's keys, before sending ---

await check('recipient with published identity keys: the share is sealed to them', async () => {
    const keys = await S.recipientKeys({ username: 'bob', ...bob.upload });
    return I.hex(keys.identityId) === I.hex(bob.own.identityId) && I.hex(keys.encPub) === I.hex(bob.own.encPub);
});

// IC-045: an app that never made identity keys is not a reason to give up on
// the share; the sender is offered a secure link instead.
await check('recipient without identity keys: NoIdentityKeys, so the sender gets the link offer', async () => {
    try { await S.recipientKeys({ username: 'bob' }); return 'resolved'; } catch (err) { return err instanceof S.NoIdentityKeys; }
});

await check('recipient keys that do not verify: the share stops, no link offer', async () => {
    try {
        await S.recipientKeys({ ...bob.upload, identity_sig: carol.upload.identity_sig });
        return 'resolved';
    } catch (err) {
        return !(err instanceof S.NoIdentityKeys);
    }
});

await check('the link offer says the recipient needs the latest version', async () =>
    S.noKeysOffer('Bob', 'password') === 'Bob needs the latest version of IronCrypto to receive shared passwords.\n\n' +
        'Send a secure link instead? It opens in any browser, stays end-to-end encrypted, and needs no account.' &&
    S.noKeysOffer('Bob', 'document').startsWith('Bob needs the latest version of IronCrypto to receive shared documents.'));

if (failed) {
    console.log(`${failed} FAILED`);
    process.exit(1);
}
console.log('all passed');
