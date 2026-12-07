/*-----------------------------------------------------------------------------
 * Contact pins (verified sharing keys, Phase 2). The contact list records the
 * keys each person had when you first shared with them; a later lookup that
 * returns different keys is a key change, and the share stops until you
 * accept it. Spec: ic-notes wiki, verified-sharing-keys Phase 2, and
 * org-crypto-design section 7.
 *
 * Pure logic over IcIdentity and Web Crypto: the network and the per-device
 * floor are passed in, so this loads unchanged in Node
 * (tests/js/contacts.mjs).
 *
 * List plaintext (JSON, AES-GCM under the DEK, aad enc("ic-contacts-v1")):
 *   { v: 1, version: N, contacts: { "<id:identity_id | acc:account_key>": entry } }
 * The version inside must equal the version the server stores it under, so an
 * old blob cannot be served under a new number.
 *---------------------------------------------------------------------------*/
var IcContacts = (function () {
    const I = (typeof IcIdentity !== 'undefined') ? IcIdentity : require('./ic-identity.js');
    const subtle = globalThis.crypto.subtle;
    const AAD = I.enc('ic-contacts-v1');

    class ContactsRollback extends Error {}

    function empty() {
        return { v: 1, version: 0, contacts: {} };
    }

    async function aesKey(dek, usages) {
        return subtle.importKey('raw', Uint8Array.from(dek), 'AES-GCM', false, usages);
    }

    async function encryptList(dek, list) {
        const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
        const pt = new TextEncoder().encode(JSON.stringify(list));
        const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: AAD }, await aesKey(dek, ['encrypt']), pt));
        const out = new Uint8Array(12 + ct.length);
        out.set(iv);
        out.set(ct, 12);
        return I.b64(out);
    }

    async function decryptList(dek, eData) {
        const bytes = I.fromB64(eData);
        const pt = await subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData: AAD },
            await aesKey(dek, ['decrypt']), bytes.slice(12));
        const list = JSON.parse(new TextDecoder().decode(pt));
        if (!list || list.v !== 1 || !Number.isInteger(list.version) || typeof list.contacts !== 'object') {
            throw new Error('not a v1 contact list');
        }
        return list;
    }

    // Checks a stored list against what this device has already seen.
    async function accept(dek, stored, floor) {
        if (!stored || !stored.version) {
            if (floor.get() > 0) throw new ContactsRollback('contact list missing after this device saw version ' + floor.get());
            return empty();
        }
        const list = await decryptList(dek, stored.e_data);
        if (list.version !== stored.version) throw new ContactsRollback('contact list version does not match its contents');
        if (list.version < floor.get()) throw new ContactsRollback('contact list is older than one this device has seen');
        floor.set(list.version);
        return list;
    }

    // api.get() -> {e_data, version}; floor = {get() -> int, set(int)}.
    async function load(dek, api, floor) {
        return accept(dek, await api.get(), floor);
    }

    // Applies mutate(contacts) on top of the latest list and writes version + 1.
    // api.set(e_data, version) -> {ok: true} or {conflict: {e_data, version}}.
    async function save(dek, api, floor, list, mutate) {
        for (let attempt = 0; attempt < 3; attempt++) {
            const next = { v: 1, version: list.version + 1, contacts: JSON.parse(JSON.stringify(list.contacts)) };
            mutate(next.contacts);
            const result = await api.set(await encryptList(dek, next), next.version);
            if (result.ok) {
                floor.set(next.version);
                return next;
            }
            if (!result.conflict) throw new Error('contact list save failed');
            list = await accept(dek, result.conflict, floor);  // another device wrote first: re-apply on top
        }
        throw new Error('contact list save kept conflicting');
    }

    async function rsaHash(pubKey) {
        return I.hex(new Uint8Array(await subtle.digest('SHA-256', new TextEncoder().encode(pubKey || ''))));
    }

    function findEntry(contacts, identityId, accountKey) {
        if (identityId && contacts['id:' + identityId]) return ['id:' + identityId, contacts['id:' + identityId]];
        // By account too: a server answering with a new identity for a known
        // account must read as a change, not as a stranger.
        for (const [k, e] of Object.entries(contacts)) {
            if (e.account_key === accountKey) return [k, e];
        }
        return [null, null];
    }

    /**
     * Compares a getpubkey answer with the pins. Returns
     *   { status: 'new' | 'same' | 'updated' | 'changed' | 'invalid', key, entry, oldKey, code }
     * where entry is what the pin should become (for 'changed', only once the
     * user accepts) and code is the display security code, or null for a
     * contact whose app has no identity keys yet.
     */
    async function observe(list, recipient, now) {
        now = now || Math.floor(Date.now() / 1000);
        const hasIdentity = !!(recipient.identity_id && recipient.identity_pub && recipient.identity_sig);
        let parsed = null;
        if (hasIdentity) {
            try {
                parsed = await I.verifyPublished(recipient.identity_id, recipient.identity_pub, recipient.identity_sig);
            } catch (err) {
                return { status: 'invalid', error: err };
            }
        }
        const fresh = {
            identity_id: parsed ? recipient.identity_id : null,
            enc_pub: parsed ? I.hex(parsed.encPub) : null,
            sig_pub: parsed ? I.hex(parsed.sigPub) : null,
            rsa_sha256: await rsaHash(recipient.pub_key),
            account_key: recipient.key,
            handle: recipient.username || null,
            verified: false,
            first_seen: now,
        };
        const key = parsed ? 'id:' + recipient.identity_id : 'acc:' + recipient.key;
        const code = parsed ? I.fingerprintDisplay(await I.fingerprint(parsed.encPub, parsed.sigPub)) : null;
        const [oldKey, pin] = findEntry(list.contacts, fresh.identity_id, recipient.key);

        if (!pin) return { status: 'new', key, entry: fresh, oldKey: null, code };

        const kept = { first_seen: pin.first_seen, verified: pin.verified };
        const identityChanged = pin.identity_id
            ? (!parsed || pin.identity_id !== fresh.identity_id || pin.enc_pub !== fresh.enc_pub || pin.sig_pub !== fresh.sig_pub)
            : false;  // no identity pinned yet: its first appearance is not a change
        if (identityChanged || pin.rsa_sha256 !== fresh.rsa_sha256) {
            return { status: 'changed', key, oldKey, code, previous: pin,
                     entry: { ...fresh, first_seen: pin.first_seen, verified: false, key_changed_at: now } };
        }
        const entry = { ...fresh, ...kept };
        if (pin.key_changed_at) entry.key_changed_at = pin.key_changed_at;
        const same = oldKey === key && pin.account_key === entry.account_key && pin.handle === entry.handle
            && pin.identity_id === entry.identity_id;
        return { status: same ? 'same' : 'updated', key, oldKey, entry, code };
    }

    // The mutation that records an observation (new, updated, or an accepted change).
    function applier(observation) {
        return (contacts) => {
            if (observation.oldKey && observation.oldKey !== observation.key) delete contacts[observation.oldKey];
            contacts[observation.key] = observation.entry;
        };
    }

    // The observation to record as verified once a connect link proved the
    // keys, or null when it must not be recorded: keys whose signature fails,
    // or keys that differ from the pinned ones when the user was not warned.
    // The proofs cover the keys but not the account they are pinned under, so
    // a change is where a server swapping keys would show (IC-018).
    function verified(observation, acceptingKeyChange) {
        if (observation.status === 'invalid' || !observation.entry) return null;
        if (observation.status === 'changed' && !acceptingKeyChange) return null;
        return { ...observation, entry: { ...observation.entry, verified: true } };
    }

    // observe for the sender of a signed share, whose signature is checked
    // against the identity keys the row names, so those must verify. observe
    // skips an identity without its signature: the pin would be compared with
    // no identity keys and, once accepted, replaced by one without any (IC-029).
    // The verified keys come back as `keys`; anything else is 'invalid'.
    async function observeSender(list, person, now) {
        if (!person.identity_id || !person.identity_pub || !person.identity_sig) return { status: 'invalid' };
        let keys;
        try {
            keys = await I.verifyPublished(person.identity_id, person.identity_pub, person.identity_sig);
        } catch (err) {
            return { status: 'invalid', error: err };
        }
        return { ...(await observe(list, person, now)), keys };
    }

    // The same account with the same identity keys, whatever its RSA key: all
    // a signed share is checked against.
    function sameSigner(a, b) {
        return !!(a && b && a.identity_id) && a.account_key === b.account_key && a.identity_id === b.identity_id
            && a.enc_pub === b.enc_pub && a.sig_pub === b.sig_pub;
    }

    // The trust of a signed share that opened with the sender's keys:
    // 'verified', 'unverified' or 'changed'. Only the identity keys sign a
    // share, so a new RSA key alone keeps the pin's trust (IC-031). The pin
    // keeps its old RSA hash, so sharing to them still asks.
    function signedShareTrust(observation) {
        let trusted = observation.entry;
        if (observation.status === 'changed') {
            if (!sameSigner(observation.previous, observation.entry)) return 'changed';
            trusted = observation.previous;
        }
        return trusted.verified ? 'verified' : 'unverified';
    }

    // What a person's row on the Contacts tab says: their security code (null
    // when their app has no identity keys yet), whether it reads Verified, and
    // whether it offers Verify (tests/vectors/screen_text_v1.json).
    function contactRow(entry, code) {
        return {
            subtitle: code || 'No security code yet: their app needs an update',
            verified: !!entry.verified,
            verify: !entry.verified && !!code,
        };
    }

    return { ContactsRollback, empty, encryptList, decryptList, load, save, observe, applier, verified, rsaHash,
             observeSender, sameSigner, signedShareTrust, contactRow };
})();

if (typeof module !== 'undefined') module.exports = IcContacts;
