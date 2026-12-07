/*-----------------------------------------------------------------------------
 * Signed shares (verified sharing keys, Phase 4): a share whose key is sealed
 * to the recipient's identity key and signed by the sender's, so the server
 * can neither read it nor deliver one in someone else's name. Spec:
 * app/signed_shares.py and the ic-notes wiki (verified-sharing-keys Phase 4).
 * Byte layouts are pinned by tests/vectors/share_v2.json, which
 * tests/js/shares.mjs runs this file against.
 *
 * Pure logic over IcIdentity and Web Crypto, no DOM and no app globals, so it
 * loads unchanged in Node. Whose keys these are is the caller's question,
 * answered by the contact pins (ic-contacts.js); this file only checks that
 * the share matches the keys it is given.
 *---------------------------------------------------------------------------*/
var IcShares = (function () {
    const I = (typeof IcIdentity !== 'undefined') ? IcIdentity : require('./ic-identity.js');
    const subtle = globalThis.crypto.subtle;
    const SHARE_V2 = 2;
    const KIND_PASSWORD = 'password';
    const KIND_DOCUMENT = 'document';
    const KIND_ITEM = 'item';   // a card, an API key or a secure note (PRJ-030)
    const PASSWORD_FIELDS = ['e_title', 'e_url', 'e_username', 'e_pwd', 'e_notes'];
    const DOCUMENT_FIELDS = ['name', 'original_filename', 'file_type'];

    // The share cannot be trusted: never show its contents, only let it be rejected.
    class ShareRefused extends Error {}
    // The recipient's app has not made identity keys yet, so nothing can be sealed to them.
    class NoIdentityKeys extends Error {}

    function be8(n) {
        const out = new Uint8Array(8);
        new DataView(out.buffer).setBigUint64(0, BigInt(n));
        return out;
    }

    async function sha256(bytes) {
        return new Uint8Array(await subtle.digest('SHA-256', bytes));
    }

    function strings(row, names) {
        return names.map((name) => {
            if (typeof row[name] !== 'string') throw new Error(`${name} must be a string (empty when unused)`);
            return row[name];
        });
    }

    function context(kind, shareId, sentAt, senderIdentityId, recipientIdentityId) {
        return I.enc('ic-share-v1', kind, shareId, be8(sentAt), senderIdentityId, recipientIdentityId);
    }

    // row: the e_title ... e_notes strings as uploaded.
    function passwordItemHash(row) {
        return sha256(I.enc('ic-share-item-v1', ...strings(row, PASSWORD_FIELDS)));
    }

    // row: name, original_filename and file_type as uploaded; fileSha256: 32 bytes.
    function documentItemHash(row, fileSha256) {
        return sha256(I.enc('ic-share-item-v1', ...strings(row, DOCUMENT_FIELDS), fileSha256));
    }

    // e_data: the item's JSON under the share key, as uploaded.
    function itemShareHash(eData) {
        if (typeof eData !== 'string') throw new Error('e_data must be a string');
        return sha256(I.enc('ic-share-item-v1', eData));
    }

    async function signedMessage(ctx, sealed, itemHash) {
        return I.enc('ic-share-sig-v1', ctx, await sha256(sealed), itemHash);
    }

    // Sender: the version 2 fields of an upload. own is this account's opened
    // identity; recipient is {identityId, encPub}, already checked against the
    // pins. `fixed` ({shareId, sentAt, seal: {ephD, ephPub, iv}}) is for test vectors only.
    async function make(kind, own, recipient, shareKey, itemHash, fixed) {
        const shareId = fixed ? fixed.shareId : globalThis.crypto.getRandomValues(new Uint8Array(16));
        const sentAt = fixed ? fixed.sentAt : Math.floor(Date.now() / 1000);
        const ctx = context(kind, shareId, sentAt, own.identityId, recipient.identityId);
        const sealed = await I.seal(recipient.encPub, Uint8Array.from(shareKey), ctx, fixed && fixed.seal);
        const sig = await I.signRaw(own.sigD, own.sigPub, await signedMessage(ctx, sealed, itemHash));
        return {
            share_v: SHARE_V2,
            share_id: I.hex(shareId),
            sent_at: sentAt,
            e_share_key: I.b64(sealed),
            share_sig: I.b64(sig),
            from_identity_id: I.hex(own.identityId),
            to_identity_id: I.hex(recipient.identityId),
        };
    }

    // Recipient: checks a version 2 row against the sender's keys ({identityId,
    // sigPub}) and returns the share key. Throws ShareRefused when the share does
    // not match them: a forged or altered share, or one sent before the sender's
    // keys changed.
    async function open(kind, row, own, sender, itemHash) {
        if (row.share_v !== SHARE_V2) throw new ShareRefused('not a version 2 share');
        if (row.to_identity_id !== I.hex(own.identityId)) throw new ShareRefused('sent to another identity');
        if (row.from_identity_id !== I.hex(sender.identityId)) {
            throw new ShareRefused('the sender\'s keys have changed since this was sent');
        }
        let shareId, sealed, sig;
        try {
            shareId = I.fromHex(row.share_id);
            sealed = I.fromB64(row.e_share_key);
            sig = I.fromB64(row.share_sig);
        } catch (err) {
            throw new ShareRefused('malformed share: ' + err.message);
        }
        if (shareId.length !== 16 || !Number.isSafeInteger(row.sent_at)) throw new ShareRefused('malformed share');
        const ctx = context(kind, shareId, row.sent_at, sender.identityId, own.identityId);
        if (!(await I.verifyRaw(sender.sigPub, await signedMessage(ctx, sealed, itemHash), sig))) {
            throw new ShareRefused('signature does not verify');
        }
        try {
            return await I.openSeal(own, sealed, ctx);
        } catch (err) {
            throw new ShareRefused('share key does not open');
        }
    }

    // The item hash of a row as the recipient received it.
    async function rowItemHash(kind, row) {
        if (kind === KIND_PASSWORD) return passwordItemHash(row);
        if (kind === KIND_ITEM) return itemShareHash(row.e_data);
        if (!/^[0-9a-f]{64}$/.test(row.file_sha256 || '')) throw new ShareRefused('missing file hash');
        return documentItemHash(row, I.fromHex(row.file_sha256));
    }

    // A downloaded document must be the file the sender signed.
    async function checkFile(row, encryptedBytes) {
        if (I.hex(await sha256(encryptedBytes)) !== row.file_sha256) {
            throw new ShareRefused('the file is not the one the sender shared');
        }
    }

    // The recipient's identity keys to seal a share to, from their getpubkey answer.
    // NoIdentityKeys when their app has not made any yet, which a secure link can
    // still reach (IC-045); any other error means keys that do not verify, and the
    // share stops. Whose keys they are is the contact pin's question
    // (checkRecipientPin in ic-ui.js).
    async function recipientKeys(person) {
        if (!person.identity_id || !person.identity_pub || !person.identity_sig) {
            throw new NoIdentityKeys('the recipient has no identity keys yet');
        }
        const keys = await I.verifyPublished(person.identity_id, person.identity_pub, person.identity_sig);
        return { identityId: keys.identityId, encPub: keys.encPub };
    }

    // The question for a recipient without identity keys, as the apps put it.
    function noKeysOffer(name, kind) {
        const what = kind === KIND_DOCUMENT ? 'documents' : kind === KIND_ITEM ? 'cards, keys and notes' : 'passwords';
        return `${name} needs the latest version of IronCrypto to receive shared ${what}.\n\n` +
            'Send a secure link instead? It opens in any browser, stays end-to-end encrypted, and needs no account.';
    }

    // The label next to an incoming share, and its tone for the pill style.
    // Same words as the apps (tests/vectors/screen_text_v1.json).
    function trustLabel(trust) {
        switch (trust) {
            case 'verified': return { text: 'Verified', tone: 'good' };
            case 'changed': return { text: 'Key changed', tone: 'bad' };
            case 'refused': return { text: 'Not verifiable', tone: 'bad' };
            case 'unavailable': return { text: 'Not checked yet', tone: 'pending' };
            default: return { text: 'Not verified', tone: '' };
        }
    }

    return {
        SHARE_V2, KIND_PASSWORD, KIND_DOCUMENT, KIND_ITEM, ShareRefused, NoIdentityKeys,
        context, passwordItemHash, documentItemHash, itemShareHash, signedMessage, sha256,
        make, open, rowItemHash, checkFile, recipientKeys, noKeysOffer, trustLabel,
    };
})();

if (typeof module !== 'undefined') module.exports = IcShares;
