// Runs app/static/js/ic-identity.js against tests/vectors/identity_v1.json.
// Invoked by tests/test_identity_js.py; also runnable directly:
//   node tests/js/identity_vectors.mjs
// Prints one line per check and exits non-zero on any failure.

import fs from 'fs';
import path from 'path';
import { createRequire } from 'module';
import { fileURLToPath } from 'url';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const I = require(path.join(here, '../../js/ic-identity.js'));
const V = JSON.parse(fs.readFileSync(path.join(here, '../../vectors/identity_v1.json')));
const h = I.fromHex;
const ID = V.identity;

// --emit-upload: print one freshly created /setidentity payload as JSON and
// stop, so the Python suite can check the server accepts what the web makes.
if (process.argv.includes('--emit-upload')) {
    const { upload } = await I.create(globalThis.crypto.getRandomValues(new Uint8Array(32)));
    console.log(JSON.stringify(upload));
    process.exit(0);
}

let failed = 0;
async function check(name, fn) {
    try {
        const ok = await fn();
        if (ok !== true) throw new Error('returned ' + ok);
        console.log('PASS ' + name);
    } catch (err) {
        failed++;
        console.log('FAIL ' + name + ': ' + err.message);
    }
}
async function rejects(fn) {
    try { await fn(); return false; } catch { return true; }
}

const vectorIdentity = {
    identityId: h(ID.identity_id),
    encD: h(ID.enc_private_scalar), encPub: h(ID.enc_pub),
    sigD: h(ID.sig_private_scalar), sigPub: h(ID.sig_pub),
};
const vectorAccount = {
    identity_id: ID.identity_id,
    identity_pub: I.b64(h(ID.identity_pub)),
    identity_sig: I.b64(h(ID.identity_sig)),
    e_identity: I.b64(h(V.e_identity.combined)),
};

await check('enc encoding', () =>
    I.hex(I.enc(...V.enc_encoding.fields_utf8)) === V.enc_encoding.encoded);
await check('identity_pub', () =>
    I.hex(I.identityPub(vectorIdentity.identityId, vectorIdentity.encPub, vectorIdentity.sigPub)) === ID.identity_pub);
await check('published identity verifies', async () =>
    I.hex((await I.verifyPublished(ID.identity_id, vectorAccount.identity_pub, vectorAccount.identity_sig)).sigPub) === ID.sig_pub);
await check('fingerprint', async () =>
    I.hex(await I.fingerprint(h(ID.enc_pub), h(ID.sig_pub))) === ID.fingerprint_sha256);
await check('fingerprint display', async () =>
    I.fingerprintDisplay(await I.fingerprint(h(ID.enc_pub), h(ID.sig_pub))) === ID.fingerprint_display);
for (const c of V.signature_der.cases) {
    await check('raw signature: ' + c.case, () =>
        I.verifyRaw(h(V.signature_der.sig_pub), new TextEncoder().encode(V.signature_der.message_utf8), h(c.raw)));
}
await check('DER signature is rejected (raw only)', async () =>
    !(await I.verifyRaw(h(ID.sig_pub), h(ID.identity_pub), h(V.signature_der.cases[0].der))));

const E = V.e_identity;
await check('e_identity plaintext', () => I.hex(I.privatePlaintext(vectorIdentity)) === E.plaintext);
await check('e_identity aad', () => I.hex(I.privateAad(vectorIdentity.identityId)) === E.aad);
await check('e_identity wrap', async () =>
    I.hex(await I.wrapPrivate(h(E.dek), vectorIdentity, h(E.iv))) === E.combined);
await check('openOwn on the vector account', async () =>
    I.hex((await I.openOwn(h(E.dek), vectorAccount)).sigD) === ID.sig_private_scalar);

const S = V.seal;
await check('seal', async () => I.hex(await I.seal(h(S.recipient_enc_pub), h(S.plaintext), h(S.context),
    { ephD: h(S.ephemeral_private_scalar), ephPub: h(S.ephemeral_pub), iv: h(S.iv) })) === S.sealed);
await check('open seal', async () =>
    I.hex(await I.openSeal(vectorIdentity, h(S.sealed), h(S.context))) === S.plaintext);
await check('open seal with the wrong context fails', () =>
    rejects(() => I.openSeal(vectorIdentity, h(S.sealed), I.enc('ic-test-context-v1', 'other'))));

// Fresh identities: the path the web app runs on first unlock.
const dek = globalThis.crypto.getRandomValues(new Uint8Array(32));
const { identity, upload } = await I.create(dek);
await check('create: upload verifies and opens', async () => {
    const opened = await I.openOwn(dek, upload);
    return I.hex(opened.encD) === I.hex(identity.encD) && I.hex(opened.sigPub) === I.hex(identity.sigPub);
});
await check('create: seal to self round-trips', async () => {
    const ctx = I.enc('ic-test-context-v1', 'self');
    const msg = new TextEncoder().encode('hello');
    return I.hex(await I.openSeal(identity, await I.seal(identity.encPub, msg, ctx), ctx)) === I.hex(msg);
});
await check('openOwn rejects a server-swapped identity_pub', async () => {
    const other = (await I.create(dek)).upload;
    const swapped = { ...upload, identity_pub: other.identity_pub, identity_sig: other.identity_sig, identity_id: other.identity_id };
    return rejects(() => I.openOwn(dek, swapped));
});
await check('openOwn rejects the wrong DEK', () =>
    rejects(() => I.openOwn(globalThis.crypto.getRandomValues(new Uint8Array(32)), upload)));
await check('openOwn rejects e_identity moved to another identity id', async () => {
    const other = (await I.create(dek)).upload;
    return rejects(() => I.openOwn(dek, { ...other, e_identity: upload.e_identity }));
});

process.exit(failed ? 1 : 0);
