/*-----------------------------------------------------------------------------
 * Identity keys: the per-account P-256 keys that verified sharing and orgs
 * trust. Spec: ic-notes wiki, org-crypto-design sections 2 and 3. Byte layouts
 * are pinned by ironcrypto-web/tests/vectors/identity_v1.json, which
 * tests/js/identity_vectors.mjs runs this file against.
 *
 * Pure Web Crypto, no DOM and no app globals, so it loads unchanged in Node.
 * All byte values are Uint8Array.
 *---------------------------------------------------------------------------*/
var IcIdentity = (function () {
    const subtle = globalThis.crypto.subtle;
    const SUITE_P256 = new Uint8Array([0x01]);
    const SEAL_VERSION = 0x01;
    const EC_SIGN = { name: 'ECDSA', namedCurve: 'P-256' };
    const EC_DH = { name: 'ECDH', namedCurve: 'P-256' };
    const ECDSA_SHA256 = { name: 'ECDSA', hash: 'SHA-256' };
    const utf8 = new TextEncoder();

    let own = null;  // this account's unlocked identity, set after unlock

    function concat(...parts) {
        const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
        let i = 0;
        for (const p of parts) { out.set(p, i); i += p.length; }
        return out;
    }

    // enc(f1, f2, ...): each field as a 4-byte big-endian length, then its bytes.
    function enc(...fields) {
        const parts = [];
        for (let f of fields) {
            if (typeof f === 'string') f = utf8.encode(f);
            const len = new Uint8Array(4);
            new DataView(len.buffer).setUint32(0, f.length);
            parts.push(len, f);
        }
        return concat(...parts);
    }

    function dec(bytes) {
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        const fields = [];
        let i = 0;
        while (i < bytes.length) {
            if (i + 4 > bytes.length) throw new Error('truncated length prefix');
            const n = view.getUint32(i);
            i += 4;
            if (i + n > bytes.length) throw new Error('truncated field');
            fields.push(bytes.slice(i, i + n));
            i += n;
        }
        return fields;
    }

    function equal(a, b) {
        if (a.length !== b.length) return false;
        let diff = 0;
        for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
        return diff === 0;
    }

    function hex(bytes) {
        return Array.from(bytes, (x) => x.toString(16).padStart(2, '0')).join('');
    }

    function fromHex(s) {
        if (!/^([0-9a-f]{2})*$/.test(s)) throw new Error('bad hex');
        return Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16));
    }

    function b64(bytes) {
        let s = '';
        for (const x of bytes) s += String.fromCharCode(x);
        return btoa(s);
    }

    function fromB64(s) {
        return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
    }

    function b64url(bytes) {
        return b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function fromB64url(s) {
        return fromB64(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4));
    }

    function checkPoint(p, name) {
        if (!(p instanceof Uint8Array) || p.length !== 65 || p[0] !== 0x04) {
            throw new Error(`${name} must be a 65-byte uncompressed P-256 point`);
        }
    }

    // Web Crypto imports a private scalar only as JWK, which also wants x and y.
    function importPrivate(d, pub, alg, usages) {
        checkPoint(pub, 'public key');
        const jwk = { kty: 'EC', crv: 'P-256', d: b64url(d), x: b64url(pub.slice(1, 33)), y: b64url(pub.slice(33)), ext: false };
        return subtle.importKey('jwk', jwk, alg, false, usages);
    }

    function importPublic(pub, alg, usages) {
        checkPoint(pub, 'public key');
        return subtle.importKey('raw', pub, alg, false, usages);
    }

    async function generatePair(alg, usages) {
        const pair = await subtle.generateKey(alg, true, usages);
        const jwk = await subtle.exportKey('jwk', pair.privateKey);
        const pub = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
        return { d: fromB64url(jwk.d), pub };
    }

    function identityPub(identityId, encPub, sigPub) {
        return enc('ic-identity-v1', SUITE_P256, identityId, encPub, sigPub);
    }

    function parseIdentityPub(bytes) {
        const f = dec(bytes);
        if (f.length !== 5 || new TextDecoder().decode(f[0]) !== 'ic-identity-v1') {
            throw new Error('not an ic-identity-v1 record');
        }
        if (!equal(f[1], SUITE_P256)) throw new Error('unsupported identity key suite');
        if (f[2].length !== 16) throw new Error('identity id must be 16 bytes');
        checkPoint(f[3], 'enc_pub');
        checkPoint(f[4], 'sig_pub');
        return { identityId: f[2], encPub: f[3], sigPub: f[4] };
    }

    // Signatures are raw r || s (64 bytes) everywhere, which is Web Crypto's native form.
    async function signRaw(sigD, sigPub, message) {
        const key = await importPrivate(sigD, sigPub, EC_SIGN, ['sign']);
        return new Uint8Array(await subtle.sign(ECDSA_SHA256, key, message));
    }

    async function verifyRaw(sigPub, message, raw) {
        if (raw.length !== 64) return false;
        const key = await importPublic(sigPub, EC_SIGN, ['verify']);
        return subtle.verify(ECDSA_SHA256, key, raw, message);
    }

    // Checks a published identity (own or someone else's): format, the id it
    // names, and the self-signature. Says nothing about whose keys these are.
    async function verifyPublished(identityIdHex, identityPubB64, identitySigB64) {
        const pubBytes = fromB64(identityPubB64);
        const parsed = parseIdentityPub(pubBytes);
        if (hex(parsed.identityId) !== identityIdHex) throw new Error('identity_pub names a different id');
        if (!(await verifyRaw(parsed.sigPub, pubBytes, fromB64(identitySigB64)))) {
            throw new Error('identity self-signature does not verify');
        }
        return parsed;
    }

    async function fingerprint(encPub, sigPub) {
        return new Uint8Array(await subtle.digest('SHA-256', enc('ic-fp-v1', SUITE_P256, sigPub, encPub)));
    }

    function fingerprintDisplay(fp) {
        return hex(fp.slice(0, 16)).match(/.{4}/g).join(' ');
    }

    function privatePlaintext(id) {
        return enc('ic-identity-key-v1', SUITE_P256, id.encD, id.encPub, id.sigD, id.sigPub);
    }

    function privateAad(identityId) {
        return enc('ic-identity-priv-v1', identityId);
    }

    async function aesKey(raw, usages) {
        return subtle.importKey('raw', Uint8Array.from(raw), 'AES-GCM', false, usages);
    }

    // e_identity: base64(IV || ciphertext || tag) under the DEK, like every record.
    async function wrapPrivate(dek, id, iv) {
        iv = iv || globalThis.crypto.getRandomValues(new Uint8Array(12));
        const key = await aesKey(dek, ['encrypt']);
        const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: privateAad(id.identityId) }, key, privatePlaintext(id));
        return concat(iv, new Uint8Array(ct));
    }

    async function unwrapPrivate(dek, identityId, combined) {
        const key = await aesKey(dek, ['decrypt']);
        const plain = new Uint8Array(await subtle.decrypt(
            { name: 'AES-GCM', iv: combined.slice(0, 12), additionalData: privateAad(identityId) }, key, combined.slice(12)));
        const f = dec(plain);
        if (f.length !== 6 || new TextDecoder().decode(f[0]) !== 'ic-identity-key-v1' || !equal(f[1], SUITE_P256)) {
            throw new Error('not an ic-identity-key-v1 record');
        }
        return { identityId, encD: f[2], encPub: f[3], sigD: f[4], sigPub: f[5] };
    }

    // A new identity and the /service2/setidentity payload for it.
    async function create(dek) {
        const encPair = await generatePair(EC_DH, ['deriveBits']);
        const sigPair = await generatePair(EC_SIGN, ['sign', 'verify']);
        const id = {
            identityId: globalThis.crypto.getRandomValues(new Uint8Array(16)),
            encD: encPair.d, encPub: encPair.pub, sigD: sigPair.d, sigPub: sigPair.pub,
        };
        const pub = identityPub(id.identityId, id.encPub, id.sigPub);
        return {
            identity: id,
            upload: {
                identity_id: hex(id.identityId),
                identity_pub: b64(pub),
                identity_sig: b64(await signRaw(id.sigD, id.sigPub, pub)),
                e_identity: b64(await wrapPrivate(dek, id)),
            },
        };
    }

    // Opens this account's own identity from the account record. The public
    // keys inside e_identity are the authority; the server's identity_pub must
    // match them, and a mismatch means the server copy was changed.
    async function openOwn(dek, acc) {
        const published = await verifyPublished(acc.identity_id, acc.identity_pub, acc.identity_sig);
        const id = await unwrapPrivate(dek, published.identityId, fromB64(acc.e_identity));
        if (!equal(id.encPub, published.encPub) || !equal(id.sigPub, published.sigPub)) {
            throw new Error('published identity keys do not match this account\'s private keys');
        }
        return id;
    }

    async function sealKey(ephPub, recipientPub, shared, context) {
        const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
        return subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt: concat(ephPub, recipientPub), info: enc('ic-seal-v1', context) },
            ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    }

    // Anonymous public-key encryption to recipientPub. `fixed` ({ephD, ephPub, iv}) is for test vectors only.
    async function seal(recipientPub, plaintext, context, fixed) {
        const eph = fixed ? { d: fixed.ephD, pub: fixed.ephPub } : await generatePair(EC_DH, ['deriveBits']);
        const iv = fixed ? fixed.iv : globalThis.crypto.getRandomValues(new Uint8Array(12));
        const ephKey = await importPrivate(eph.d, eph.pub, EC_DH, ['deriveBits']);
        const recipient = await importPublic(recipientPub, EC_DH, []);
        const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: recipient }, ephKey, 256));
        const key = await sealKey(eph.pub, recipientPub, shared, context);
        const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: context }, key, plaintext);
        return concat(new Uint8Array([SEAL_VERSION]), eph.pub, iv, new Uint8Array(ct));
    }

    async function openSeal(id, sealed, context) {
        if (sealed[0] !== SEAL_VERSION) throw new Error('unknown seal version');
        const ephPub = sealed.slice(1, 66);
        const me = await importPrivate(id.encD, id.encPub, EC_DH, ['deriveBits']);
        const eph = await importPublic(ephPub, EC_DH, []);
        const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: eph }, me, 256));
        const key = await sealKey(ephPub, id.encPub, shared, context);
        return new Uint8Array(await subtle.decrypt(
            { name: 'AES-GCM', iv: sealed.slice(66, 78), additionalData: context }, key, sealed.slice(78)));
    }

    return {
        enc, dec, hex, fromHex, b64, fromB64, b64url, fromB64url,
        identityPub, parseIdentityPub, verifyPublished,
        signRaw, verifyRaw,
        fingerprint, fingerprintDisplay,
        privatePlaintext, privateAad, wrapPrivate, unwrapPrivate,
        create, openOwn, seal, openSeal,
        setOwn: (id) => { own = id; },
        getOwn: () => own,
        clearOwn: () => { own = null; },
    };
})();

if (typeof module !== 'undefined') module.exports = IcIdentity;
