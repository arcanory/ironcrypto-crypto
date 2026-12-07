/*-----------------------------------------------------------------------------
 * Connect links (verified sharing keys, Phase 3): two people verify each
 * other's keys with a single-use link, https://.../connect/<id>#<secret>.
 * The part after # never reaches the server, so the server cannot forge the
 * proofs below. Spec: ic-notes wiki, verified-sharing-keys Phase 3; the byte
 * layouts are pinned by tests/vectors/connect_v1.json (tests/connect_reference.py).
 *
 *   k        HKDF-SHA256(ikm = secret, salt = empty, info = enc("ic-connect-mac-v1", id))
 *   party    identity_id, enc_pub, sig_pub, SHA-256 of the RSA pub_key string
 *   proof_a  HMAC(k, enc("ic-connect-a-v1", id, creator party))
 *   proof_b  HMAC(k, enc("ic-connect-b-v1", id, creator identity_id, acceptor party))
 *   e_secret AES-GCM(DEK, enc(secret, note), aad = enc("ic-connect-secret-v1", id))
 *
 * Pure Web Crypto over IcIdentity, no DOM, so it loads unchanged in Node
 * (tests/js/connect.mjs).
 *---------------------------------------------------------------------------*/
var IcConnect = (function () {
    const I = (typeof IcIdentity !== 'undefined') ? IcIdentity : require('./ic-identity.js');
    const subtle = globalThis.crypto.subtle;
    const utf8 = new TextEncoder();

    class ConnectProofError extends Error {}

    function random(n) {
        return globalThis.crypto.getRandomValues(new Uint8Array(n));
    }

    async function macKey(id, secret) {
        const ikm = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
        return subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: I.enc('ic-connect-mac-v1', id) },
            ikm, { name: 'HMAC', hash: 'SHA-256', length: 256 }, true, ['sign', 'verify']);
    }

    async function rsaSha256(pubKey) {
        return new Uint8Array(await subtle.digest('SHA-256', utf8.encode(pubKey || '')));
    }

    // A party from verified identity keys ({identityId, encPub, sigPub}) and an RSA pub_key string.
    async function party(keys, pubKey) {
        return [keys.identityId, keys.encPub, keys.sigPub, await rsaSha256(pubKey)];
    }

    function messageA(id, creator) {
        return I.enc('ic-connect-a-v1', id, ...creator);
    }

    function messageB(id, creatorIdentityId, acceptor) {
        return I.enc('ic-connect-b-v1', id, creatorIdentityId, ...acceptor);
    }

    async function sign(key, message) {
        return new Uint8Array(await subtle.sign('HMAC', key, message));
    }

    // Constant time, by Web Crypto.
    async function verify(key, message, proofB64) {
        let proof;
        try { proof = I.fromB64(proofB64 || ''); } catch (e) { return false; }
        return proof.length === 32 && subtle.verify('HMAC', key, proof, message);
    }

    function secretAad(id) {
        return I.enc('ic-connect-secret-v1', id);
    }

    async function wrapSecret(dek, id, secret, note, iv) {
        iv = iv || random(12);
        const key = await subtle.importKey('raw', Uint8Array.from(dek), 'AES-GCM', false, ['encrypt']);
        const ct = new Uint8Array(await subtle.encrypt(
            { name: 'AES-GCM', iv, additionalData: secretAad(id) }, key, I.enc(secret, utf8.encode(note || ''))));
        const out = new Uint8Array(12 + ct.length);
        out.set(iv);
        out.set(ct, 12);
        return I.b64(out);
    }

    async function unwrapSecret(dek, id, eSecret) {
        const bytes = I.fromB64(eSecret);
        const key = await subtle.importKey('raw', Uint8Array.from(dek), 'AES-GCM', false, ['decrypt']);
        const plain = new Uint8Array(await subtle.decrypt(
            { name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData: secretAad(id) }, key, bytes.slice(12)));
        const f = I.dec(plain);
        if (f.length !== 2 || f[0].length !== 32) throw new Error('not a connect link secret');
        return { secret: f[0], note: new TextDecoder().decode(f[1]) };
    }

    function linkUrl(origin, id, secret) {
        return origin.replace(/\/+$/, '') + '/connect/' + I.b64url(id) + '#' + I.b64url(secret);
    }

    // {id, secret} from a link as sent (/connect/<id>#<secret>) or as the app
    // page receives it after the server's redirect (/?connect=<id>#<secret>), or null.
    function parseLink(href) {
        let u;
        try { u = new URL(href, 'https://www.ironcrypto.com'); } catch (e) { return null; }
        const m = /^\/connect\/([^/]+)\/?$/.exec(u.pathname);
        const id = m ? m[1] : u.searchParams.get('connect');
        const s = /^#([A-Za-z0-9_-]{43})$/.exec(u.hash);
        if (!id || !/^[A-Za-z0-9_-]{22}$/.test(id) || !s) return null;
        return { id, secret: s[1] };
    }

    /**
     * A new link made by `own` (IcIdentity.getOwn()) whose RSA pub_key is
     * ownPubKey. upload is the /service2/connect/create body; url is what the
     * user sends. `fixed` ({id, secret, iv}) is for tests only.
     */
    async function create(dek, own, ownPubKey, note, fixed) {
        const id = fixed ? fixed.id : random(16);
        const secret = fixed ? fixed.secret : random(32);
        const k = await macKey(id, secret);
        const proofA = await sign(k, messageA(id, await party(own, ownPubKey)));
        return {
            id, secret,
            upload: {
                id: I.b64url(id),
                e_secret: await wrapSecret(dek, id, secret, note, fixed && fixed.iv),
                proof_a: I.b64(proofA),
            },
        };
    }

    // A person as the server describes them (getpubkey shape): their published
    // identity checked against its self-signature, plus the display code.
    async function published(person) {
        if (!person || !person.identity_id || !person.identity_pub || !person.identity_sig) {
            throw new ConnectProofError('no identity keys');
        }
        const keys = await I.verifyPublished(person.identity_id, person.identity_pub, person.identity_sig);
        const code = I.fingerprintDisplay(await I.fingerprint(keys.encPub, keys.sigPub));
        return { keys, code };
    }

    /**
     * Acceptor side. link is parseLink()'s {id, secret} (base64url) and data is
     * GET /service2/connect/<id>. Throws ConnectProofError unless the creator's
     * keys are the ones the link was made with. Returns the creator's code, and
     * proof_b to post once the user confirms.
     */
    async function checkCreator(link, data, own, ownPubKey) {
        const id = I.fromB64url(link.id);
        const k = await macKey(id, I.fromB64url(link.secret));
        let creator;
        try {
            creator = await published(data.creator);
        } catch (err) {
            throw new ConnectProofError('creator keys invalid: ' + err.message);
        }
        if (!(await verify(k, messageA(id, await party(creator.keys, data.creator.pub_key)), data.proof_a))) {
            throw new ConnectProofError('creator proof does not match');
        }
        const proofB = await sign(k, messageB(id, creator.keys.identityId, await party(own, ownPubKey)));
        return { code: creator.code, proof_b: I.b64(proofB) };
    }

    /**
     * Creator side, for a link from GET /service2/connect/list that someone
     * accepted. Throws ConnectProofError unless the acceptor holds the link's
     * secret and these are the keys they proved. Returns their code and the
     * note the creator wrote.
     */
    async function checkAcceptor(dek, link, own) {
        const id = I.fromB64url(link.id);
        const { secret, note } = await unwrapSecret(dek, id, link.e_secret);
        let acceptor;
        try {
            acceptor = await published(link.acceptor);
        } catch (err) {
            throw new ConnectProofError('acceptor keys invalid: ' + err.message);
        }
        const k = await macKey(id, secret);
        const message = messageB(id, own.identityId, await party(acceptor.keys, link.acceptor.pub_key));
        if (!(await verify(k, message, link.proof_b))) {
            throw new ConnectProofError('acceptor proof does not match');
        }
        return { code: acceptor.code, note };
    }

    return {
        ConnectProofError, macKey, rsaSha256, party, wrapSecret, unwrapSecret,
        linkUrl, parseLink, create, checkCreator, checkAcceptor,
    };
})();

if (typeof module !== 'undefined') module.exports = IcConnect;
