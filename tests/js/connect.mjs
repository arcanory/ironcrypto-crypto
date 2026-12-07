// Runs app/static/js/ic-connect.js against tests/vectors/connect_v1.json and
// through a full connect between two fresh accounts, including the swaps a
// server could try. Invoked by tests/test_identity_js.py; also runnable directly:
//   node tests/js/connect.mjs
// Prints one line per check and exits non-zero on any failure.

import fs from 'fs';
import path from 'path';
import { createRequire } from 'module';
import { fileURLToPath } from 'url';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const I = require(path.join(here, '../../js/ic-identity.js'));
const X = require(path.join(here, '../../js/ic-connect.js'));
const V = JSON.parse(fs.readFileSync(path.join(here, '../../vectors/connect_v1.json')));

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
async function proofError(fn) {
    try { await fn(); return false; } catch (err) { return err instanceof X.ConnectProofError; }
}

// --- Vectors ---

const vecPerson = (p) => ({ identity_id: p.identity_id, identity_pub: p.identity_pub_b64, identity_sig: p.identity_sig_b64, pub_key: p.pub_key });
const keysOf = (p) => I.parseIdentityPub(I.fromB64(p.identity_pub_b64));
const vecId = I.fromHex(V.link_id);
const vecSecret = I.fromHex(V.secret);
const vecDek = I.fromHex(V.e_secret.dek);
const vecLink = { id: V.link_id_b64url, secret: V.secret_b64url };

await check('mac key', async () => {
    const k = await globalThis.crypto.subtle.exportKey('raw', await X.macKey(vecId, vecSecret));
    return I.hex(new Uint8Array(k)) === V.mac_key;
});

await check('creator makes proof_a and e_secret', async () => {
    const made = await X.create(vecDek, keysOf(V.creator), V.creator.pub_key, V.e_secret.note,
        { id: vecId, secret: vecSecret, iv: I.fromHex(V.e_secret.iv) });
    return made.upload.proof_a === V.proof_a_b64 && made.upload.e_secret === V.e_secret.combined_b64
        && made.upload.id === V.link_id_b64url;
});

await check('acceptor checks proof_a and makes proof_b', async () => {
    const out = await X.checkCreator(vecLink, { creator: vecPerson(V.creator), proof_a: V.proof_a_b64 },
        keysOf(V.acceptor), V.acceptor.pub_key);
    return out.proof_b === V.proof_b_b64;
});

await check('creator opens e_secret and checks proof_b', async () => {
    const out = await X.checkAcceptor(vecDek,
        { id: V.link_id_b64url, e_secret: V.e_secret.combined_b64, acceptor: vecPerson(V.acceptor), proof_b: V.proof_b_b64 },
        keysOf(V.creator));
    return out.note === V.e_secret.note && /^[0-9a-f]{4}( [0-9a-f]{4}){7}$/.test(out.code);
});

await check('parses the link', async () => {
    const parsed = X.parseLink(V.link);
    const redirected = X.parseLink('https://www.ironcrypto.com/?connect=' + V.link_id_b64url + '#' + V.secret_b64url);
    return parsed.id === V.link_id_b64url && parsed.secret === V.secret_b64url
        && redirected.id === parsed.id && redirected.secret === parsed.secret
        && X.linkUrl('https://www.ironcrypto.com/', vecId, vecSecret) === V.link
        && X.parseLink('/connect/short#' + V.secret_b64url) === null
        && X.parseLink('/connect/' + V.link_id_b64url) === null
        && X.parseLink('/?connect=' + V.link_id_b64url + '#short') === null;
});

// --- A connect between two fresh accounts, and what a server could try ---

async function account(pubKey) {
    const dek = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const { identity, upload } = await I.create(dek);
    return { dek, own: identity, person: { ...upload, pub_key: pubKey } };
}
const alice = await account('rsa-alice');
const bob = await account('rsa-bob');
const mallory = await account('rsa-mallory');

const made = await X.create(alice.dek, alice.own, 'rsa-alice', 'for Bob');
const link = { id: made.upload.id, secret: I.b64url(made.secret) };
const served = { creator: alice.person, proof_a: made.upload.proof_a };

let accepted;
await check('round trip', async () => {
    const out = await X.checkCreator(link, served, bob.own, 'rsa-bob');
    accepted = { id: made.upload.id, e_secret: made.upload.e_secret, acceptor: bob.person, proof_b: out.proof_b };
    const back = await X.checkAcceptor(alice.dek, accepted, alice.own);
    return back.note === 'for Bob';
});

await check('both sides see the right codes', async () => {
    const out = await X.checkCreator(link, served, bob.own, 'rsa-bob');
    const aliceCode = I.fingerprintDisplay(await I.fingerprint(alice.own.encPub, alice.own.sigPub));
    const bobCode = I.fingerprintDisplay(await I.fingerprint(bob.own.encPub, bob.own.sigPub));
    const back = await X.checkAcceptor(alice.dek, accepted, alice.own);
    return out.code === aliceCode && back.code === bobCode;
});

await check('server swaps the creator identity: refused', () =>
    proofError(() => X.checkCreator(link, { creator: { ...mallory.person, pub_key: 'rsa-alice' }, proof_a: made.upload.proof_a }, bob.own, 'rsa-bob')));

await check('server swaps the creator RSA key: refused', () =>
    proofError(() => X.checkCreator(link, { creator: { ...alice.person, pub_key: 'rsa-mallory' }, proof_a: made.upload.proof_a }, bob.own, 'rsa-bob')));

await check('server makes its own link for a stranger: refused', async () => {
    const fake = await X.create(mallory.dek, mallory.own, 'rsa-mallory', '');
    return proofError(() => X.checkCreator(link, { creator: mallory.person, proof_a: fake.upload.proof_a }, bob.own, 'rsa-bob'));
});

await check('wrong secret in the link: refused', () =>
    proofError(() => X.checkCreator({ id: link.id, secret: I.b64url(new Uint8Array(32)) }, served, bob.own, 'rsa-bob')));

await check('server swaps the acceptor identity: refused', () =>
    proofError(() => X.checkAcceptor(alice.dek, { ...accepted, acceptor: { ...mallory.person, pub_key: 'rsa-bob' } }, alice.own)));

await check('server swaps the acceptor RSA key: refused', () =>
    proofError(() => X.checkAcceptor(alice.dek, { ...accepted, acceptor: { ...bob.person, pub_key: 'rsa-mallory' } }, alice.own)));

await check('proof_b for another creator does not count', async () => {
    const other = await X.create(mallory.dek, mallory.own, 'rsa-mallory', '');
    const otherLink = { id: other.upload.id, secret: I.b64url(other.secret) };
    const out = await X.checkCreator(otherLink, { creator: mallory.person, proof_a: other.upload.proof_a }, bob.own, 'rsa-bob');
    return proofError(() => X.checkAcceptor(alice.dek, { ...accepted, proof_b: out.proof_b }, alice.own));
});

await check('garbage proof: refused', () =>
    proofError(() => X.checkAcceptor(alice.dek, { ...accepted, proof_b: 'not base64!' }, alice.own)));

await check('e_secret moved to another link id does not open', async () => {
    try {
        await X.unwrapSecret(alice.dek, globalThis.crypto.getRandomValues(new Uint8Array(16)), made.upload.e_secret);
        return false;
    } catch (err) {
        return true;
    }
});

if (failed) {
    console.log(`${failed} FAILED`);
    process.exit(1);
}
console.log('all passed');
