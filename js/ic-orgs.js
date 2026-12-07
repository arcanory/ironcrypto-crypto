/*-----------------------------------------------------------------------------
 * Organizations (PRJ-013 Phase 1): the membership ledger, invites, grants and
 * vault items, client side. Spec: ic-notes wiki, org-crypto-design sections 4
 * to 6 and 8a; the server's copy of the byte layouts is app/orgs.py and the
 * executable spec tests/org_reference.py, pinned by tests/vectors/org_v1.json.
 *
 * The server stores and relays. This file is what decides who is a member and
 * with which keys: verifyLedger() replays the ledger from the create entry, and
 * every grant, proof and item is checked against the keys it states, never
 * against keys the server hands out on the side.
 *
 *   ledger entry  enc("ic-orgledger-v1", org_id, seq, prev_hash, type, body, signer_acc_id)
 *   entry hash    SHA-256(entry || sig)
 *   grant         seal(member enc_pub, VK, enc("ic-grant-v1", org_id, vault_id, kv, acc_id)),
 *                 signed over enc("ic-grant-sig-v1", context, SHA-256(sealed))
 *   invite        /join/<invite_id>#<secret>; k = HKDF(secret, info = enc("ic-invite-mac-v1", org_id, invite_id))
 *   e_secrets     seal(admin enc_pub, secret, enc("ic-invite-secret-v1", org_id, invite_id, admin_acc_id))
 *   invite_sig    the inviter over enc("ic-invite-v2", org_id, invite_id, inviter_acc_id, SHA-256(secret),
 *                 email, expires_at (u64 seconds), enc(sealed_to...)): who it is for, until when, and
 *                 who holds its secret (IC-058, IC-069, IC-070)
 *   close entry   body enc(invite_id): an admin ends an invite (Cancel, Decline, Remove), IC-070
 *   vault name    AES-GCM(VK, name, aad = enc("ic-vault-name-v1", org_id, vault_id))
 *   item          e_data AES-GCM(IK, JSON, aad = enc("ic-item-v1", vault_id, item_uid));
 *                 e_item_key AES-GCM(VK, IK, aad = enc("ic-itemkey-v1", vault_id, kv, item_uid))
 *
 * Pure Web Crypto over IcIdentity, no DOM, so it loads unchanged in Node
 * (tests/js/orgs.mjs). Ids are Uint8Array inside, lowercase hex on the wire.
 *---------------------------------------------------------------------------*/
var IcOrgs = (function () {
    const I = (typeof IcIdentity !== 'undefined') ? IcIdentity : require('./ic-identity.js');
    const subtle = globalThis.crypto.subtle;
    const utf8 = new TextEncoder();
    const ZERO_HASH = new Uint8Array(32);
    const ADMIN_ROLES = ['owner', 'admin'];
    const BODY_FIELDS = { create: 3, add: 4, role: 2, remove: 1, close: 1 };

    class LedgerError extends Error {}
    class ProofError extends Error {}

    function random(n) {
        return globalThis.crypto.getRandomValues(new Uint8Array(n));
    }

    function text(bytes) {
        return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    }

    function u64(n) {
        const out = new Uint8Array(8);
        new DataView(out.buffer).setBigUint64(0, BigInt(n));
        return out;
    }

    async function sha256(bytes) {
        return new Uint8Array(await subtle.digest('SHA-256', bytes));
    }

    function concat(a, b) {
        const out = new Uint8Array(a.length + b.length);
        out.set(a);
        out.set(b, a.length);
        return out;
    }

    // --- Ledger ---

    function entryBytes(orgId, seq, prevHash, type, body, signerAccId) {
        return I.enc('ic-orgledger-v1', orgId, u64(seq), prevHash, type, I.enc(...body), signerAccId);
    }

    /**
     * A signed entry ready for /service2/org/create or /service2/org/ledger.
     * own is IcIdentity.getOwn(). Returns {entry, sig} (base64) and hash (bytes).
     */
    async function makeEntry(orgId, seq, prevHash, type, body, signerAccId, own) {
        const raw = entryBytes(orgId, seq, prevHash, type, body, signerAccId);
        const sig = await I.signRaw(own.sigD, own.sigPub, raw);
        return { entry: I.b64(raw), sig: I.b64(sig), hash: await sha256(concat(raw, sig)) };
    }

    function parseEntry(row) {
        const raw = I.fromB64(row.entry);
        const sig = I.fromB64(row.sig);
        const f = I.dec(raw);
        if (f.length !== 7 || text(f[0]) !== 'ic-orgledger-v1') throw new LedgerError('not an ic-orgledger-v1 entry');
        if (f[1].length !== 16 || f[2].length !== 8 || f[3].length !== 32 || sig.length !== 64) {
            throw new LedgerError('ledger entry field sizes are wrong');
        }
        const type = text(f[4]);
        if (!(type in BODY_FIELDS)) throw new LedgerError('unknown ledger entry type ' + type);
        const body = I.dec(f[5]);
        if (body.length !== BODY_FIELDS[type]) throw new LedgerError(type + ' body has the wrong number of fields');
        const seq = Number(new DataView(f[2].buffer, f[2].byteOffset, 8).getBigUint64(0));
        return { raw, sig, orgId: f[1], seq, prevHash: f[3], type, body, signer: text(f[6]) };
    }

    function memberFrom(identityPubBytes, role) {
        const keys = I.parseIdentityPub(identityPubBytes);
        return { role, identityPub: identityPubBytes, identityId: keys.identityId, encPub: keys.encPub, sigPub: keys.sigPub };
    }

    function owners(members) {
        return Object.values(members).filter((m) => m.role === 'owner').length;
    }

    /**
     * Replays ledger entries (rows from GET /service2/org/<id>/ledger, oldest first)
     * and returns the verified state: {orgId, handle, seq, head, members: {accId: member},
     * former (members removed), usedInvites (a Set of the invite ids an add used or a close
     * ended: none of them admits anyone)}.
     * `prior` is a state this client verified earlier (kept under the DEK); the rows then
     * continue from it, and a ledger that does not extend it (shorter, or forked) is
     * refused. `serverSeq` is the ledger_seq the server reports, checked against prior.
     */
    async function verifyLedger(orgIdHex, rows, prior, serverSeq) {
        const orgId = I.fromHex(orgIdHex);
        let state = prior ? clone(prior) : null;
        if (prior && serverSeq !== undefined && serverSeq < prior.seq) {
            throw new LedgerError('the server sent an older ledger than this device has seen');
        }
        for (const row of rows) {
            const e = parseEntry(row);
            if (I.hex(e.orgId) !== orgIdHex) throw new LedgerError('entry belongs to another org');
            const expectSeq = state ? state.seq + 1 : 0;
            const expectPrev = state ? I.fromHex(state.head) : ZERO_HASH;
            if (e.seq !== expectSeq) throw new LedgerError(`expected seq ${expectSeq}, got ${e.seq}`);
            if (I.hex(e.prevHash) !== I.hex(expectPrev)) throw new LedgerError('entry does not follow the head');

            if (e.type === 'create') {
                if (state) throw new LedgerError('create after the first entry');
                const accId = text(e.body[1]);
                if (accId !== e.signer) throw new LedgerError('create signed by someone else');
                const creator = memberFrom(e.body[2], 'owner');
                await checkSig(creator, e);
                state = { orgId: orgIdHex, handle: text(e.body[0]), seq: 0, head: '', members: { [accId]: creator }, former: {},
                          usedInvites: new Set() };
            } else {
                if (!state) throw new LedgerError('ledger does not start with create');
                const signer = state.members[e.signer];
                if (!signer) throw new LedgerError('entry signed by someone who is not a member');
                await checkSig(signer, e);
                apply(state, e, signer, I.hex(await sha256(concat(e.raw, e.sig))));
            }
            state.seq = e.seq;
            state.head = I.hex(await sha256(concat(e.raw, e.sig)));
        }
        if (!state) throw new LedgerError('empty ledger');
        return state;
    }

    async function checkSig(member, e) {
        if (!(await I.verifyRaw(member.sigPub, e.raw, e.sig))) throw new LedgerError(`bad signature on seq ${e.seq}`);
    }

    // The same rules the server enforces (org_api.py), applied to the ledger itself. `hash` is
    // the entry's hash, kept for an add so confirmJoin can tell this chain's add from another's.
    function apply(state, e, signer, hash) {
        const members = state.members;
        if (e.type === 'close') {
            // IC-070: an admin ended this invite, so a server cannot serve it as waiting again.
            if (!ADMIN_ROLES.includes(signer.role)) throw new LedgerError('close signed by a non-admin');
            if (e.body[0].length !== 16) throw new LedgerError('close of an invite id that is not 16 bytes');
            const inviteId = I.hex(e.body[0]);
            if (state.usedInvites.has(inviteId)) throw new LedgerError('close of an invite already used or closed');
            state.usedInvites.add(inviteId);
            return;
        }
        const accId = text(e.body[0]);
        const target = members[accId];
        if (e.type === 'add') {
            if (!ADMIN_ROLES.includes(signer.role)) throw new LedgerError('add signed by a non-admin');
            if (target) throw new LedgerError('add of someone already a member');
            const role = text(e.body[2]);
            if (role !== 'member' && role !== 'admin') throw new LedgerError('add with role ' + role);
            // IC-068: an invite admits once. Without this a server could serve a removed member's
            // used invite as waiting again, and an admin's client would let them back in.
            const inviteId = I.hex(e.body[3]);
            if (state.usedInvites.has(inviteId)) throw new LedgerError('add with an invite already used or closed');
            state.usedInvites.add(inviteId);
            members[accId] = Object.assign(memberFrom(e.body[1], role), { inviteId, addedSeq: e.seq, addedHash: hash });
        } else if (e.type === 'role') {
            const role = text(e.body[1]);
            if (signer.role !== 'owner') throw new LedgerError('role change signed by a non-owner');
            if (!target || !['owner', 'admin', 'member'].includes(role)) throw new LedgerError('bad role change');
            if (target.role === 'owner' && role !== 'owner' && owners(members) === 1) throw new LedgerError('last owner demoted');
            target.role = role;
        } else if (e.type === 'remove') {
            if (!target) throw new LedgerError('remove of a non-member');
            const self = target === signer;
            if (!self && !ADMIN_ROLES.includes(signer.role)) throw new LedgerError('remove signed by a non-admin');
            if (target.role === 'owner' && signer.role !== 'owner') throw new LedgerError('owner removed by a non-owner');
            if (target.role === 'owner' && owners(members) === 1) throw new LedgerError('last owner removed');
            // Kept so entries they signed while a member can still be checked (confirmJoin).
            state.former[accId] = target;
            delete members[accId];
        }
    }

    function clone(state) {
        const members = {};
        for (const [k, m] of Object.entries(state.members)) members[k] = Object.assign({}, m);
        return Object.assign({}, state, { members, former: Object.assign({}, state.former), usedInvites: new Set(state.usedInvites) });
    }

    function isAdmin(state, accId) {
        const m = state.members[accId];
        return !!m && ADMIN_ROLES.includes(m.role);
    }

    /** IC-068: the verified ledger removed this account and has not added it back. Their next
     * join waits for an admin to approve it, even from the invited email. */
    function wasRemoved(state, accId) {
        return !state.members[accId] && !!state.former[accId];
    }

    /** IC-069: someone this invite's secret is sealed to (row.sealed_to, which the inviter
     * signed) is no longer an owner or admin of the verified ledger, so it can admit no one:
     * they could join under an account of their own. An invite made before sealed_to was
     * signed (no list) cannot either. admit() refuses it; the screens say to send a new one. */
    function unusable(state, row) {
        return !Array.isArray(row.sealed_to) || row.sealed_to.some((accId) => !isAdmin(state, accId));
    }

    /** IC-070: the invite's signed expiry (unix seconds) has passed on this device's clock. */
    function lapsed(row, nowSeconds) {
        return typeof row.expires_at !== 'number' || nowSeconds >= row.expires_at;
    }

    /**
     * Why a join from this invite row waits for an admin's Admit instead of going through on
     * its own, or null: 'removed' (the ledger removed them before, IC-068), 'email' (signed
     * in with another email than the invite's), 'lapsed' (its signed expiry passed before an
     * admin's device got to it, IC-070). In that order when several apply.
     */
    function approvalReason(state, row, nowSeconds) {
        if (row.acceptor && wasRemoved(state, row.acceptor.acc_id)) return 'removed';
        if (!row.email_match) return 'email';
        if (lapsed(row, nowSeconds)) return 'lapsed';
        return null;
    }

    // A state as plain JSON (for storage under the DEK), and back.
    function membersToJson(map) {
        const out = {};
        for (const [k, m] of Object.entries(map || {})) {
            out[k] = { role: m.role, identityPub: I.b64(m.identityPub), inviteId: m.inviteId, addedSeq: m.addedSeq,
                       addedHash: m.addedHash };
        }
        return out;
    }

    function membersFromJson(map) {
        const out = {};
        for (const [k, m] of Object.entries(map || {})) {
            out[k] = Object.assign(memberFrom(I.fromB64(m.identityPub), m.role),
                                   { inviteId: m.inviteId, addedSeq: m.addedSeq, addedHash: m.addedHash });
        }
        return out;
    }

    function stateToJson(state) {
        return { orgId: state.orgId, handle: state.handle, seq: state.seq, head: state.head,
                 members: membersToJson(state.members), former: membersToJson(state.former),
                 usedInvites: [...state.usedInvites] };
    }

    // A state saved before IC-068 has no usedInvites, and the ledger is replayed from the start.
    function stateFromJson(json) {
        if (!Array.isArray(json.usedInvites)) throw new LedgerError('saved state does not list the invites used');
        return { orgId: json.orgId, handle: json.handle, seq: json.seq, head: json.head,
                 members: membersFromJson(json.members), former: membersFromJson(json.former),
                 usedInvites: new Set(json.usedInvites) };
    }

    // A verified state saved under the DEK, so this device can continue from it and
    // notice a ledger served shorter or forked (rollback). `extra` rides along
    // ({confirmed: true} once this member's join proof checked out).
    function stateAad(orgIdHex) {
        return I.enc('ic-org-state-v1', I.fromHex(orgIdHex));
    }

    async function sealState(dek, state, extra) {
        const json = Object.assign(stateToJson(state), { extra: extra || {} });
        return wrapUnderDek(dek, utf8.encode(JSON.stringify(json)), stateAad(state.orgId));
    }

    async function openState(dek, orgIdHex, sealed) {
        const json = JSON.parse(text(await unwrapUnderDek(dek, sealed, stateAad(orgIdHex))));
        if (json.orgId !== orgIdHex) throw new LedgerError('saved state is for another org');
        return { state: stateFromJson(json), extra: json.extra || {} };
    }

    // --- Creating an org ---

    /** The /service2/org/create body. `fixedOrgId` is for tests only. */
    async function createOrg(handle, ownAccId, own, fixedOrgId) {
        const orgId = fixedOrgId || random(16);
        const identityPub = I.identityPub(own.identityId, own.encPub, own.sigPub);
        const e = await makeEntry(orgId, 0, ZERO_HASH, 'create', [handle, ownAccId, identityPub], ownAccId, own);
        return { org_id: I.hex(orgId), handle, entry: e.entry, sig: e.sig };
    }

    async function appendEntry(state, type, body, ownAccId, own) {
        const e = await makeEntry(I.fromHex(state.orgId), state.seq + 1, I.fromHex(state.head), type, body, ownAccId, own);
        return { org_id: state.orgId, entry: e.entry, sig: e.sig, hash: e.hash };
    }

    function roleEntry(state, accId, role, ownAccId, own) {
        return appendEntry(state, 'role', [accId, role], ownAccId, own);
    }

    function removeEntry(state, accId, ownAccId, own) {
        return appendEntry(state, 'remove', [accId], ownAccId, own);
    }

    /** IC-070: ends an invite (Cancel, Decline, Remove) in the ledger, so no client admits with it. */
    function closeEntry(state, inviteIdHex, ownAccId, own) {
        return appendEntry(state, 'close', [I.fromHex(inviteIdHex)], ownAccId, own);
    }

    // --- Invites ---

    async function inviteKey(secret, orgId, inviteId) {
        const ikm = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
        return subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: I.enc('ic-invite-mac-v1', orgId, inviteId) },
            ikm, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign', 'verify']);
    }

    function memberMessage(orgId, inviteId, accId, identityPub) {
        return I.enc('ic-join-member-v1', orgId, inviteId, accId, identityPub);
    }

    function adminMessage(orgId, inviteId, adminSigPub, headHash) {
        return I.enc('ic-join-admin-v1', orgId, inviteId, adminSigPub, headHash);
    }

    async function hmac(secret, orgId, inviteId, message) {
        const k = await inviteKey(secret, orgId, inviteId);
        return new Uint8Array(await subtle.sign('HMAC', k, message));
    }

    async function hmacOk(secret, orgId, inviteId, message, proofB64) {
        let proof;
        try { proof = I.fromB64(proofB64 || ''); } catch (e) { return false; }
        const k = await inviteKey(secret, orgId, inviteId);
        return proof.length === 32 && subtle.verify('HMAC', k, proof, message);
    }

    function secretContext(orgId, inviteId, adminAccId) {
        return I.enc('ic-invite-secret-v1', orgId, inviteId, adminAccId);
    }

    // IC-058: the inviting admin signs the invite, binding its secret (by hash) to them. The
    // secret reaches each admin in an anonymous seal, which anyone could make, so admit
    // accepts a secret only under this signature by an admin of the verified ledger.
    // IC-069: it lists who the secret is sealed to, so an admit checks they are all still
    // admins. IC-070: the email and the expiry are the inviter's word, not the server's.
    function inviteMessage(orgId, inviteId, inviterAccId, secretHash, email, expiresAt, sealedTo) {
        return I.enc('ic-invite-v2', orgId, inviteId, inviterAccId, secretHash, email, u64(expiresAt), I.enc(...sealedTo));
    }

    const INVITE_DAYS = 7;

    function joinUrl(origin, inviteId, secret) {
        return origin.replace(/\/+$/, '') + '/join/' + I.hex(inviteId) + '#' + I.b64url(secret);
    }

    // {inviteId, secret} (hex, base64url) from /join/<id>#<secret>, or from /?join=<id>#<secret>
    // after the server's redirect, or null.
    function parseJoinLink(href) {
        let u;
        try { u = new URL(href, 'https://www.ironcrypto.com'); } catch (e) { return null; }
        const m = /^\/join\/([^/]+)\/?$/.exec(u.pathname);
        const id = m ? m[1] : u.searchParams.get('join');
        const s = /^#([A-Za-z0-9_-]{43})$/.exec(u.hash);
        if (!id || !/^[0-9a-f]{32}$/.test(id) || !s) return null;
        return { inviteId: id, secret: s[1] };
    }

    /**
     * An admin's new invite. The secret is sealed to every admin in the verified state,
     * so any of them can admit, and signed by this admin with the email, the expiry (7 days
     * from now) and who it is sealed to (inviteMessage). Returns {url, upload} where upload is
     * the /service2/org/invite/create body. `fixed` ({inviteId, secret, expiresAt}) is for
     * tests only.
     */
    async function createInvite(state, email, origin, ownAccId, own, fixed) {
        const orgId = I.fromHex(state.orgId);
        const inviteId = fixed ? fixed.inviteId : random(16);
        const secret = fixed ? fixed.secret : random(32);
        const expiresAt = fixed && fixed.expiresAt ? fixed.expiresAt : Math.floor(Date.now() / 1000) + INVITE_DAYS * 86400;
        email = email.trim();  // as the server keeps it, so the signature checks out against its copy
        const eSecrets = {};
        for (const [accId, m] of Object.entries(state.members)) {
            if (!ADMIN_ROLES.includes(m.role)) continue;
            eSecrets[accId] = I.b64(await I.seal(m.encPub, secret, secretContext(orgId, inviteId, accId)));
        }
        const sealedTo = Object.keys(eSecrets).sort();
        const secretHash = await sha256(secret);
        const inviteSig = await I.signRaw(own.sigD, own.sigPub,
            inviteMessage(orgId, inviteId, ownAccId, secretHash, email, expiresAt, sealedTo));
        return {
            url: joinUrl(origin, inviteId, secret),
            upload: { org_id: state.orgId, invite_id: I.hex(inviteId), email, e_secrets: eSecrets, sealed_to: sealedTo,
                      expires_at: expiresAt, secret_hash: I.b64(secretHash), invite_sig: I.b64(inviteSig) },
        };
    }

    async function wrapUnderDek(dek, plain, aad) {
        const iv = random(12);
        const key = await subtle.importKey('raw', Uint8Array.from(dek), 'AES-GCM', false, ['encrypt']);
        const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plain));
        return I.b64(concat(iv, ct));
    }

    async function unwrapUnderDek(dek, b64, aad) {
        const bytes = I.fromB64(b64);
        const key = await subtle.importKey('raw', Uint8Array.from(dek), 'AES-GCM', false, ['decrypt']);
        return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData: aad }, key, bytes.slice(12)));
    }

    function memberSecretAad(inviteId) {
        return I.enc('ic-invite-member-secret-v1', inviteId);
    }

    /**
     * The invitee's /service2/org/invite/accept body. link is parseJoinLink()'s result,
     * orgIdHex comes from GET /service2/org/invite/<id>. The secret is kept under the
     * invitee's own DEK so their client can check proof_admin once they are admitted.
     */
    async function acceptInvite(link, orgIdHex, ownAccId, own, dek) {
        const inviteId = I.fromHex(link.inviteId);
        const secret = I.fromB64url(link.secret);
        const identityPub = I.identityPub(own.identityId, own.encPub, own.sigPub);
        const proof = await hmac(secret, I.fromHex(orgIdHex), inviteId, memberMessage(I.fromHex(orgIdHex), inviteId, ownAccId, identityPub));
        return {
            invite_id: link.inviteId,
            proof_member: I.b64(proof),
            e_member_secret: await wrapUnderDek(dek, secret, memberSecretAad(inviteId)),
        };
    }

    /**
     * Admin side, for an accepted row from GET /service2/org/<id>/invites. Refuses an invite
     * the verified ledger already used or closed (IC-068, IC-070), opens the sealed secret,
     * checks that an admin of the verified ledger signed the invite over it, the email, the
     * expiry and who it is sealed to (IC-058), and that all of those are still admins
     * (IC-069), checks the acceptor's published keys and proof_member, and returns the
     * /service2/org/ledger body (add entry plus proof_admin) and the hash it makes the new
     * head. Throws ProofError if anything does not match: refuse and tell admins. The caller
     * holds the join for an admin's approval when approvalReason says so. The expiry is not
     * checked here: an admin may still admit someone whose invite lapsed.
     */
    async function admit(state, row, ownAccId, own, role) {
        const orgId = I.fromHex(state.orgId);
        const inviteId = I.fromHex(row.invite_id);
        if (state.usedInvites.has(I.hex(inviteId))) throw new ProofError('this invite was already used or closed');
        if (!Array.isArray(row.sealed_to) || typeof row.expires_at !== 'number' || typeof row.email !== 'string') {
            throw new ProofError('this invite was made before invites were signed with who they are sealed to');
        }
        if (!row.e_secret) throw new ProofError('this invite\'s secret is not sealed to you');
        let secret;
        try {
            secret = await I.openSeal(own, I.fromB64(row.e_secret), secretContext(orgId, inviteId, ownAccId));
        } catch (err) {
            throw new ProofError('this invite\'s secret does not open');
        }
        const inviter = state.members[row.inviter];
        if (!inviter || !ADMIN_ROLES.includes(inviter.role)) {
            throw new ProofError('this invite was not made by an admin of this organization');
        }
        let inviteSig = null;
        try { inviteSig = I.fromB64(row.invite_sig || ''); } catch (err) { /* refused below */ }
        const signed = inviteMessage(orgId, inviteId, row.inviter, await sha256(secret), row.email, row.expires_at, row.sealed_to);
        if (!inviteSig || !(await I.verifyRaw(inviter.sigPub, signed, inviteSig))) {
            throw new ProofError('this invite is not signed by the admin who made it');
        }
        // IC-069: everyone who holds the secret must still be an admin, or one who left could
        // join again under an account of their own.
        if (unusable(state, row)) throw new ProofError('someone this invite was shared with is no longer an admin');
        const p = row.acceptor;
        let keys;
        try {
            keys = await I.verifyPublished(p.identity_id, p.identity_pub, p.identity_sig);
        } catch (err) {
            throw new ProofError('acceptor keys invalid: ' + err.message);
        }
        const identityPub = I.identityPub(keys.identityId, keys.encPub, keys.sigPub);
        if (!(await hmacOk(secret, orgId, inviteId, memberMessage(orgId, inviteId, p.acc_id, identityPub), row.proof_member))) {
            throw new ProofError('proof_member does not match: someone other than the invitee, or other keys');
        }
        const add = await appendEntry(state, 'add', [p.acc_id, identityPub, role || 'member', inviteId], ownAccId, own);
        const proofAdmin = await hmac(secret, orgId, inviteId, adminMessage(orgId, inviteId, own.sigPub, add.hash));
        return {
            upload: { org_id: state.orgId, entry: add.entry, sig: add.sig, invite_id: row.invite_id, proof_admin: I.b64(proofAdmin) },
            head: add.hash,
            member: { accId: p.acc_id, encPub: keys.encPub },
        };
    }

    /**
     * Invitee side, once admitted: `state` is the verified ledger, myInvite is
     * GET /service2/org/<id>'s my_invite. Checks that the admin who signed this member's
     * add entry held the invite secret, so the ledger came from the org that invited them,
     * not from a server inventing one. Throws ProofError otherwise.
     */
    async function confirmJoin(state, rows, myInvite, ownAccId, dek) {
        const inviteId = I.fromHex(myInvite.invite_id);
        const secret = await unwrapUnderDek(dek, myInvite.e_member_secret, memberSecretAad(inviteId));
        const row = rows.find((r) => r.seq === myInvite.admitted_seq);
        if (!row) throw new ProofError('my add entry is not in the ledger');
        const e = parseEntry(row);
        if (e.type !== 'add' || text(e.body[0]) !== ownAccId || I.hex(e.body[3]) !== myInvite.invite_id) {
            throw new ProofError('the entry at my admitted seq is not my add');
        }
        // IC-059: the row is fetched again, so it must be the add the verified chain holds, not
        // another org's: otherwise a server could pair a real admin's proof with a ledger of its own.
        const me = state.members[ownAccId];
        const hash = await sha256(concat(e.raw, e.sig));
        if (!me || !me.addedHash || I.hex(hash) !== me.addedHash) {
            throw new ProofError('my add entry is not the one in the verified ledger');
        }
        // The signer may have left since; the ledger replay already proved they were an admin then.
        const signer = state.members[e.signer] || state.former[e.signer];
        if (!signer) throw new ProofError('the admin who admitted me is not in the ledger state');
        const sigPub = signer.sigPub;
        const orgId = I.fromHex(state.orgId);
        if (!(await hmacOk(secret, orgId, inviteId, adminMessage(orgId, inviteId, sigPub, hash), myInvite.proof_admin))) {
            throw new ProofError('proof_admin does not match');
        }
        return true;
    }

    /**
     * How this account came into a verified ledger: 'creator' or 'admitted'. Throws
     * ProofError when the ledger does not list it, or lists it with keys that are not its
     * own (keysChanged: true).
     */
    function ownPlace(state, ownAccId, own) {
        const me = state.members[ownAccId];
        if (!me) throw new ProofError('the verified ledger does not list this account');
        if (I.hex(me.identityPub) !== I.hex(I.identityPub(own.identityId, own.encPub, own.sigPub))) {
            throw Object.assign(new ProofError('the ledger lists this account with keys that are not its own'), { keysChanged: true });
        }
        return me.inviteId ? 'admitted' : 'creator';
    }

    /**
     * Run before trusting an org's vault keys. The creator signed the create entry with its
     * own keys, so the ledger vouches for it. Anyone an admin added checks that the admin held
     * the invite secret (confirmJoin): without that, a server could sign an org of its own
     * around this member's public keys and hand them vault keys it knows. `confirmed` is true
     * once this device has checked (saved with the state); `rowsFrom(seq)` fetches ledger rows
     * from seq. Returns 'creator' or 'admitted'; throws ProofError.
     */
    async function checkOwnJoin(state, ownAccId, own, myInvite, confirmed, dek, rowsFrom) {
        const place = ownPlace(state, ownAccId, own);
        if (place === 'creator' || confirmed) return place;
        const me = state.members[ownAccId];
        if (!myInvite || !myInvite.e_member_secret || myInvite.invite_id !== me.inviteId
            || myInvite.admitted_seq !== me.addedSeq) {
            throw new ProofError('no proof that an admin of this org admitted this account');
        }
        await confirmJoin(state, await rowsFrom(myInvite.admitted_seq), myInvite, ownAccId, dek);
        return place;
    }

    // --- Vaults, grants, items ---

    function grantContext(orgId, vaultId, kv, accId) {
        return I.enc('ic-grant-v1', orgId, vaultId, u64(kv), accId);
    }

    /** One grant for /service2/org/vault/create or /service2/org/grant. */
    async function makeGrant(orgIdHex, vaultIdHex, kv, accId, memberEncPub, vk, own) {
        const ctx = grantContext(I.fromHex(orgIdHex), I.fromHex(vaultIdHex), kv, accId);
        const sealed = await I.seal(memberEncPub, vk, ctx);
        const sig = await I.signRaw(own.sigD, own.sigPub, I.enc('ic-grant-sig-v1', ctx, await sha256(sealed)));
        return { acc_id: accId, e_vault_key: I.b64(sealed), grant_sig: I.b64(sig) };
    }

    /**
     * Opens a grant served to this member, after checking it was signed by an admin in
     * the verified ledger state. Returns the 32-byte vault key. Throws ProofError.
     */
    async function openGrant(state, grant, ownAccId, own) {
        if (!isAdmin(state, grant.granted_by)) throw new ProofError('grant signed by someone who is not an admin');
        const ctx = grantContext(I.fromHex(state.orgId), I.fromHex(grant.vault_id), grant.kv, ownAccId);
        const sealed = I.fromB64(grant.e_vault_key);
        const msg = I.enc('ic-grant-sig-v1', ctx, await sha256(sealed));
        if (!(await I.verifyRaw(state.members[grant.granted_by].sigPub, msg, I.fromB64(grant.grant_sig)))) {
            throw new ProofError('grant signature does not verify');
        }
        return I.openSeal(own, sealed, ctx);
    }

    async function gcm(keyBytes, usage) {
        return subtle.importKey('raw', Uint8Array.from(keyBytes), 'AES-GCM', false, [usage]);
    }

    async function seal32(keyBytes, plain, aad, iv) {
        iv = iv || random(12);
        const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, await gcm(keyBytes, 'encrypt'), plain));
        return I.b64(concat(iv, ct));
    }

    async function open32(keyBytes, b64, aad) {
        const bytes = I.fromB64(b64);
        return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData: aad },
            await gcm(keyBytes, 'decrypt'), bytes.slice(12)));
    }

    function nameAad(orgIdHex, vaultIdHex) {
        return I.enc('ic-vault-name-v1', I.fromHex(orgIdHex), I.fromHex(vaultIdHex));
    }

    /**
     * A new vault: its key, and the /service2/org/vault/create body with grants to
     * `members` ([{accId, encPub}], including the creator). `fixedVaultId` for tests only.
     */
    async function createVault(state, name, members, ownAccId, own, fixedVaultId) {
        const vaultId = I.hex(fixedVaultId || random(16));
        const vk = random(32);
        const grants = [];
        for (const m of members) grants.push(await makeGrant(state.orgId, vaultId, 1, m.accId, m.encPub, vk, own));
        return {
            vk,
            upload: { org_id: state.orgId, vault_id: vaultId, e_name: await seal32(vk, utf8.encode(name), nameAad(state.orgId, vaultId)), grants },
        };
    }

    /**
     * Who a new vault is granted to: every member in the verified ledger except accounts the
     * server reports deleted (`gone`, from GET /service2/org/<id>), which it refuses grants for.
     * Returns [{accId, encPub}].
     */
    function grantees(state, gone) {
        const out = new Set(gone || []);
        return Object.entries(state.members).filter(([accId]) => !out.has(accId)).map(([accId, m]) => ({ accId, encPub: m.encPub }));
    }

    /**
     * IC-050: what an admin's client grants on its own. A member admitted whose grants did not
     * all post has no vault key, and their invite is no longer waiting. `vaults` are GET
     * /service2/org/<id> rows, whose `granted` (admins only) lists who holds a grant at the
     * current kv. Only on a plan where every member holds every vault, never to a deleted
     * account. Returns [{vaultId, kv, accId}]; org_v1.json missing_grants pins the rule.
     */
    function missingGrants(state, vaults, gone, limits) {
        if (!limits || limits.vault_access !== 'all') return [];
        const out = new Set(gone || []);
        const missing = [];
        for (const v of vaults || []) {
            if (!Array.isArray(v.granted)) continue;
            const has = new Set(v.granted);
            for (const accId of Object.keys(state.members)) {
                if (!has.has(accId) && !out.has(accId)) missing.push({ vaultId: v.vault_id, kv: v.kv, accId });
            }
        }
        return missing;
    }

    /**
     * IC-060: the grants a remaining admin's client signs before an admin stops being one. A
     * grant opens only while its signer is an admin in the verified ledger (openGrant), so once an
     * owner or admin is removed (a deleted one too) or demoted, every grant they signed stops
     * opening. Re-sign first, then post the remove or role entry. `vaults` are GET
     * /service2/org/<id> rows, whose `granted` (admins only) names who holds a grant at the
     * current kv; every holder the ledger lists is re-signed, never a deleted account, and the
     * target only when `demote` (they stay a member). Nothing when the target is not an admin.
     * Returns [{vaultId, kv, accId}]; org_v1.json regrants pins the rule.
     */
    function regrants(state, target, vaults, gone, demote) {
        if (!isAdmin(state, target)) return [];
        const out = new Set(gone || []);
        const list = [];
        for (const v of vaults || []) {
            if (!Array.isArray(v.granted)) continue;
            const has = new Set(v.granted);
            for (const accId of Object.keys(state.members)) {
                if (has.has(accId) && !out.has(accId) && (demote || accId !== target)) list.push({ vaultId: v.vault_id, kv: v.kv, accId });
            }
        }
        return list;
    }

    /**
     * IC-060: what removing `accId` from the verified state takes, for the client of `ownAccId`
     * holding `vaultKeys` (vault id to key). {blocked: 'leave'}: an owner or admin leaving alone,
     * since only another admin can sign their grants again (adminLeaveText). {blocked: 'regrant'}:
     * a vault to re-sign that this client cannot open (regrantBlockedText). Otherwise {regrants}:
     * the grants to post before the remove entry, empty for a plain member.
     */
    function removeSteps(state, ownAccId, accId, vaults, gone, vaultKeys) {
        if (accId === ownAccId) return isAdmin(state, ownAccId) ? { blocked: 'leave' } : { regrants: [] };
        const list = regrants(state, accId, vaults, gone, false);
        if (list.some((g) => !(vaultKeys || {})[g.vaultId])) return { blocked: 'regrant' };
        return { regrants: list };
    }

    /**
     * IC-073: what a secure link to a login holds (Link_Share kind 'password', which the claim
     * page reads): the title, and url, username, password and notes when set. `fields` is an org
     * item or a personal record; both name the password `pwd`. Text only, so a field a newer
     * client wrote as something else never reaches the claim page.
     */
    function linkFieldsFromItem(fields) {
        const f = fields || {};
        const textOf = (v) => (typeof v === 'string' ? v : '');
        const out = { title: textOf(f.title) };
        if (textOf(f.url)) out.url = f.url;
        if (textOf(f.username)) out.username = f.username;
        if (textOf(f.pwd)) out.password = f.pwd;
        if (textOf(f.notes)) out.notes = f.notes;
        return out;
    }

    /** IC-073: only a login goes by secure link; an item of a type this version does not know never does. */
    function canSendLink(fields) {
        return itemKind(fields) === 'login';
    }

    async function vaultName(orgIdHex, vault, vk) {
        return text(await open32(vk, vault.e_name, nameAad(orgIdHex, vault.vault_id)));
    }

    function itemAad(vaultId, itemUid) {
        return I.enc('ic-item-v1', I.fromHex(vaultId), I.fromHex(itemUid));
    }

    function itemKeyAad(vaultId, kv, itemUid) {
        return I.enc('ic-itemkey-v1', I.fromHex(vaultId), u64(kv), I.fromHex(itemUid));
    }

    /**
     * The /service2/org/item/put body for `fields` (a plain object: title, url,
     * username, pwd, notes, and anything later). A new item gets a new uid and item key;
     * an edit passes the existing {item_uid, version} and keeps its item key `ik`.
     */
    async function sealItem(orgIdHex, vaultIdHex, kv, vk, fields, existing) {
        const itemUid = existing ? existing.item_uid : I.hex(random(16));
        const ik = existing && existing.ik ? existing.ik : random(32);
        return {
            ik,
            upload: {
                org_id: orgIdHex, vault_id: vaultIdHex, item_uid: itemUid, kv,
                e_item_key: await seal32(vk, ik, itemKeyAad(vaultIdHex, kv, itemUid)),
                e_data: await seal32(ik, utf8.encode(JSON.stringify(fields)), itemAad(vaultIdHex, itemUid)),
                version: existing ? existing.version : 0,
            },
        };
    }

    /** Opens an item row from GET /service2/org/<id>/items. Returns {fields, ik}. */
    async function openItem(item, vk) {
        const ik = await open32(vk, item.e_item_key, itemKeyAad(item.vault_id, item.kv, item.item_uid));
        const fields = JSON.parse(text(await open32(ik, item.e_data, itemAad(item.vault_id, item.item_uid))));
        // IC-062: anything but an object (null, a list, a number) is unreadable, as on iOS and Android.
        if (fields === null || typeof fields !== 'object' || Array.isArray(fields)) {
            throw new Error('item contents are not a JSON object');
        }
        return { fields, ik };
    }

    // --- Item types ---
    // An item's contents are an open JSON object (org-crypto-design section 6). `type` is
    // optional and absent means a login. A type this version does not know is listed by its
    // title and shown read-only, and every edit merges into the object it opened, so fields a
    // newer client wrote are never lost. Pinned by `item_types` in org_v1.json.

    const ITEM_TYPES = ['login'];

    /** The item's type if this version can edit it ('login'), else 'unknown'. null counts as absent. */
    function itemKind(fields) {
        const type = fields.type === undefined || fields.type === null ? 'login' : fields.type;
        return ITEM_TYPES.includes(type) ? type : 'unknown';
    }

    /**
     * An edited item: the form's values over the fields it opened, never the form alone.
     * Spread, not Object.assign, so a stored field named __proto__ stays a field.
     */
    function editedFields(opened, form) {
        return { ...opened, ...form };
    }

    /** The title to list an item by: '' when it has none, or one that is not text. */
    function itemTitle(fields) {
        return typeof fields.title === 'string' ? fields.title : '';
    }

    // --- Passwords from the personal vault ---

    const ITEM_FIELDS = ['title', 'username', 'pwd', 'url', 'notes'];

    /** An org item's fields from a personal record (ic-core.js `data`): the same five fields. */
    function fieldsFromPersonal(record) {
        const out = {};
        for (const f of ITEM_FIELDS) out[f] = record[f] || '';
        return out;
    }

    /** True when an org item's `fields` hold the same login as a personal record. */
    function sameLogin(record, fields) {
        const trim = (v) => (v || '').trim();
        return trim(record.title) === trim(fields.title) && trim(record.username) === trim(fields.username)
            && (record.pwd || '') === (fields.pwd || '');
    }

    // --- Screen text ---
    // What the Orgs screen says, kept out of the view so tests/js/orgs.mjs can read it. The
    // texts the apps show too are pinned in tests/vectors/screen_text_v1.json (org_*), which
    // tests/js/screen_text.mjs and the iOS tests check.

    const ROLE_LABELS = { owner: 'Owner', admin: 'Admin', member: 'Member' };

    function roleLabel(role) {
        return ROLE_LABELS[role] || 'Member';
    }

    function planLabel(plan) {
        if (!plan || plan === 'free') return 'Free plan';
        return plan.charAt(0).toUpperCase() + plan.slice(1) + ' plan';
    }

    /** The line under an org's name: role, plan, and with `counts`, how much of the plan is used. */
    function orgSummary(role, plan, counts) {
        const parts = [roleLabel(role), planLabel(plan)];
        if (counts) {
            parts.push(`${counts.members} of ${counts.memberCap} members`, `${counts.vaults} of ${counts.vaultCap} vaults`);
        }
        return parts.join(' · ');
    }

    /**
     * Why an org cannot be shown. A ledger or proof failure may be the server lying, so
     * it says so and offers no retry; anything else is a failed load the user can retry.
     */
    function problemText(err) {
        if (err instanceof ProofError && err.keysChanged) {
            return {
                title: 'Your security keys changed',
                detail: 'This organization still has the keys you had when you joined, so its vaults cannot open for you. ' +
                    'Ask an admin to remove you and send you a new invite.',
                retry: false,
            };
        }
        if (err instanceof LedgerError || err instanceof ProofError) {
            return {
                title: 'This organization could not be verified',
                detail: 'Its membership record does not check out, so it is not shown. ' +
                    'Your own passwords are not affected. Please contact support@ironcrypto.com.',
                retry: false,
            };
        }
        // PRJ-028: the server says it is not there (NotFoundError in ic-core.js): deleted, or no longer a member.
        if (err && err.name === 'NotFoundError') {
            return { title: 'This organization is gone',
                detail: 'It was deleted, or you are no longer a member. Your own passwords are not affected.', retry: false };
        }
        return { title: 'Could not load this organization', detail: 'Check your connection and try again.', retry: true };
    }

    /**
     * An invite row on the Members tab (GET /service2/org/<id>/invites). `state` picks the
     * buttons: open (cancel), approve (admit or decline), joining, refused and expired
     * (remove), listed (none: the deleted account above has to go first). The flags:
     * `unusable` when someone its secret is sealed to is no longer an admin (unusable, IC-069);
     * `refused` when this browser's proof check failed; `stillListed` when the acceptor's
     * account id is still in the ledger from an account they deleted; `wasRemoved` when the
     * verified ledger removed them before (wasRemoved), so an admin approves their return
     * (IC-068); `lapsed` when its signed expiry has passed on this device (lapsed, IC-070).
     * An admitted invite is a member now and is not listed: null.
     */
    function inviteStatus(inv, flags) {
        const { refused, stillListed, wasRemoved, unusable, lapsed } = flags || {};
        if (inv.admitted_seq !== null && inv.admitted_seq !== undefined) return null;
        if (unusable) {
            return { state: 'refused', text: 'Cannot be used: an admin at the time it was sent is no longer an admin. ' +
                'Remove it and send a new invite.' };
        }
        if (inv.acceptor && refused) {
            return { state: 'refused', text: 'Not admitted: their proof does not match this invite, so the link may have ' +
                'been intercepted. Remove it and send a new one.' };
        }
        if (inv.acceptor && stillListed) {
            return { state: 'listed', text: 'Their deleted account is still in the member list. Remove it, and they join ' +
                'the next time you open IronCrypto.' };
        }
        if (inv.acceptor && wasRemoved) {
            return { state: 'approve', text: 'Removed from this organization before. Admit only if you mean to let them back in.' };
        }
        if (inv.acceptor && !inv.email_match) {
            return { state: 'approve', text: 'Accepted while signed in with a different email. Admit only if you know ' +
                'the link reached the right person.' };
        }
        if (inv.acceptor && lapsed) {
            return { state: 'approve', text: 'Accepted, but the invite expired before anyone admitted them. Admit only if ' +
                'you know the link reached the right person.' };
        }
        if (inv.acceptor) return { state: 'joining', text: 'Accepted, joining now' };
        if (inv.expired || lapsed) return { state: 'expired', text: 'Expired before anyone accepted it' };
        return { state: 'open', text: 'Not accepted yet' };
    }

    /**
     * An admin's question before admitting someone whose join waits for them. `why` is
     * approvalReason's: 'removed' (removed before, IC-068), 'email' (signed in with another
     * email) or 'lapsed' (the invite expired before anyone admitted them, IC-070). `who` is
     * the acceptor as the screen names people, `email` the invite's. `refused` and `moved` say
     * why an admit did not go through.
     */
    function admitText(who, email, handle, why) {
        const vaults = `They will see every vault in ${handle}.`;
        const intro = {
            removed: [`${who} was removed from ${handle} before, and accepted the invite you sent to ${email}.`,
                `Admit them only if you mean to let them back in. ${vaults}`],
            email: [`${who} accepted the invite you sent to ${email}, but signed in to IronCrypto with a different email.`,
                `Admit them only if you know the link reached the right person. ${vaults}`],
            lapsed: [`${who} accepted the invite you sent to ${email}, but it expired before anyone admitted them.`,
                `Admit them only if you know the link reached the right person. ${vaults}`],
        };
        return {
            title: why === 'removed' ? `Admit ${who} again?` : `Admit ${who}?`,
            intro: intro[why] || intro.email,
            confirm: 'Admit',
            refused: 'Their proof does not match this invite, so they were not admitted.',
            moved: 'The organization changed meanwhile. Please try again.',
        };
    }

    /**
     * A member whose account was deleted. The server stops serving them at once, but only an
     * admin's client can take them off the ledger, so the row stays until one does.
     */
    /** IC-060: an owner or admin taps Leave. Another admin has to remove them (and re-sign first). */
    function adminLeaveText(role, handle) {
        const detail = (by) => `Members open the vaults in ${handle} with keys you signed. When ${by} removes you, ` +
            'their app signs those keys again first, so nobody loses a vault.';
        return role === 'owner'
            ? { title: 'Ask another owner to remove you', detail: detail('another owner') }
            : { title: 'Ask an owner or admin to remove you', detail: detail('an owner or another admin') };
    }

    /** IC-060: removing an owner or admin needs vaults this client cannot open re-signed first. */
    function regrantBlockedText(who, handle) {
        return {
            title: `Cannot remove ${who} yet`,
            detail: `Some vaults in ${handle} open with keys ${who} signed, and you cannot open them to sign again. ` +
                `Ask an owner who can open every vault to remove ${who}.`,
        };
    }

    function goneMemberText(handle) {
        return {
            title: 'Deleted account', pill: 'Account deleted', removeTitle: 'Remove the deleted account?',
            removeIntro: `This member deleted their IronCrypto account and can no longer open anything in ${handle}. ` +
                'Removing them takes them off the member list.',
        };
    }

    /**
     * The picker that adds passwords from the personal vault to an org vault. `n` is how many
     * are ticked.
     */
    function addFromVaultText(vaultName, handle, n) {
        const passwords = (k) => (k === 1 ? '1 password' : `${k} passwords`);
        return {
            title: `Add passwords to ${vaultName}`,
            intro: `Pick passwords from your own vault. Every member of ${handle} can see and change them.`,
            confirm: n ? `Add ${passwords(n)}` : 'Add passwords',
            count: `${n} selected`,
            search: 'Search your passwords',
            selectAll: 'Select all',
            clear: 'Clear',
            added: 'Added',
            removeLabel: 'Remove them from my vault',
            already: `Already in ${vaultName}`,
            empty: 'Your own vault has no passwords yet.',
            noMatch: 'No passwords match your search.',
        };
    }

    /** The line over a vault's items. */
    function vaultMeta(items, members) {
        // Items, not passwords: a vault can hold types other than logins (IC-049, IC-055).
        return `${items === 1 ? '1 item' : items + ' items'} · ` +
            (members === 1 ? 'only you so far' : members === 2 ? 'shared with both members' : `shared with all ${members} members`);
    }

    /** Under Members: what a security code is for. */
    function membersIntro(handle) {
        return `Everyone in ${handle} can use its vaults. A security code comes from that person's own app: ` +
            'compare it with them, in person or on a call, to be sure it is really them.';
    }

    /** The line with an item's form: where it is and who sees a change. */
    function itemIntro(vaultName, handle, editing) {
        const where = `In the ${vaultName} vault of ${handle}.`;
        return editing ? `${where} Changes are seen by every member.` : `${where} Every member can see and change it.`;
    }

    /** Asked before an item is deleted. `title` is the item's, empty when it has none. */
    function deleteItemText(title, vaultName) {
        return { title: `Delete ${title || 'this password'}?`,
            detail: `It is deleted for everyone who can use ${vaultName}. This cannot be undone.`, confirm: 'Delete' };
    }

    /**
     * PRJ-028: asked before an owner or admin deletes a vault. `items` is how many items it holds
     * (items, not logins: a vault can hold other types, as in vaultMeta). Gone for every member.
     */
    function deleteVaultText(vaultName, handle, items) {
        const what = items === 1 ? 'the 1 item' : `the ${items} items`;
        return {
            title: `Delete ${vaultName}?`,
            detail: [items ? `This deletes ${vaultName} and ${what} in it for every member of ${handle}.`
                : `${vaultName} is empty. This deletes it for every member of ${handle}.`, 'This cannot be undone.'],
            confirm: 'Delete',
            done: `${vaultName} was deleted.`,
        };
    }

    /**
     * PRJ-028: asked before an owner deletes the org. The owner types the name to confirm; `typed`
     * is what is in the field, and `ready` says whether it names the org (any case, spaces trimmed).
     */
    function deleteOrgText(handle, members, vaults, typed) {
        const who = members <= 1 ? '' : members === 2 ? ' for both members' : ` for all ${members} members`;
        const what = !vaults ? '' : vaults === 1 ? ', with its vault and every item in it'
            : `, with its ${vaults} vaults and every item in them`;
        return {
            title: `Delete ${handle}?`,
            detail: [`This deletes ${handle}${who}${what}.`, `This cannot be undone. The name ${handle} cannot be used again.`],
            label: `Type ${handle} to confirm`,
            confirm: 'Delete',
            mismatch: `That is not ${handle}. Type the name exactly as shown.`,
            done: `${handle} was deleted.`,
            ready: deleteOrgMatches(typed, handle),
        };
    }

    function deleteOrgMatches(typed, handle) {
        return !!handle && (typed || '').trim().toLowerCase() === handle.toLowerCase();
    }

    /**
     * Web: the More menu in an org's header, for the org-wide actions people rarely need.
     * `owners` is how many owners the org has: a sole owner cannot leave (they delete
     * instead), as the Leave button on their member row never offered it. Empty means no
     * More button at all.
     */
    function orgMenuItems(role, owners) {
        const items = [];
        if (role && !(role === 'owner' && owners === 1)) items.push({ action: 'leave', label: 'Leave organization' });
        if (role === 'owner') items.push({ action: 'delete', label: 'Delete organization', danger: true });
        return items;
    }

    /** Web: the More menu at the end of an open vault's header. Owners and admins delete vaults. */
    function vaultMenuItems(role) {
        return role === 'owner' || role === 'admin' ? [{ action: 'delete', label: 'Delete vault', danger: true }] : [];
    }

    /** When an edit lost to someone else's save. The apps title it in their own casing. */
    function itemConflictText() {
        return { title: 'Not saved',
            detail: 'Someone else changed this password while you were editing. The latest version is shown now; open it to make your change again.' };
    }

    function addedText(n, vaultName, removed) {
        return `Added ${n === 1 ? '1 password' : n + ' passwords'} to ${vaultName}` +
            (removed ? ' and removed them from your vault.' : '.');
    }

    function addFailedText(added, total, reason) {
        return `${added} of ${total} were added. The rest were not: ${reason}`;
    }

    const FIELD_LABELS = new Map([['username', 'Username or email'], ['pwd', 'Password'], ['url', 'Website'], ['notes', 'Notes']]);

    // A field this version has no label for reads as its name: api_key and apiKey both read "Api key".
    function fieldLabel(name) {
        if (FIELD_LABELS.has(name)) return FIELD_LABELS.get(name);
        const words = name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ').trim().toLowerCase();
        return words ? words.charAt(0).toUpperCase() + words.slice(1) : name;
    }

    /**
     * An item of a type this version does not know (itemKind 'unknown'): listed by its title
     * and opened read-only, with no Edit or Delete. rows are its other fields in stored order,
     * empty ones left out; a value that is not text shows as JSON.
     */
    function unknownItemText(fields) {
        const rows = Object.entries(fields)
            .filter(([name, v]) => name !== 'type' && name !== 'title' && v !== null && v !== '')
            .map(([name, v]) => ({ label: fieldLabel(name), value: typeof v === 'string' ? v : JSON.stringify(v) }));
        return {
            title: itemTitle(fields) || 'Untitled',
            meta: 'View only in this version',
            intro: 'This version of IronCrypto can show this item but not change it. Update IronCrypto to edit it.',
            close: 'Close',
            copied: 'Copied',
            rows,
        };
    }

    // A join link walks its holder through three steps, and a card says where they are on
    // each screen: the home page (sign in), the master password screens, the Orgs screen.

    const JOIN_STEPS = [['signin', 'Sign in'], ['unlock', 'Unlock'], ['join', 'Join']];

    /** The step tracker for someone at step `at`: each step 'done', 'current' or 'todo'. */
    function joinSteps(at) {
        const i = JOIN_STEPS.findIndex(([step]) => step === at);
        return JOIN_STEPS.map(([step, label], n) => ({ step, label, state: n < i ? 'done' : n === i ? 'current' : 'todo' }));
    }

    function sameEmail(a, b) {
        return !!a && !!b && a.trim().toLowerCase() === b.trim().toLowerCase();
    }

    // Signed in with an email other than the invite's: joining still works, but waits for an admin.
    function otherEmailText(handle, inviteEmail, signedIn) {
        return `This invite went to ${inviteEmail}, but you are signed in as ${signedIn}. An admin of ${handle} ` +
            `has to approve you, unless you sign out and sign in with ${inviteEmail}.`;
    }

    /**
     * The invite card before the Orgs screen. `screen` is 'signin' (home page), 'create' (new
     * master password) or 'unlock'. `preview` is GET /service2/org/invite/<id>/preview; null
     * while it loads or if it failed, {invalid: true} when the invite is gone. `signedIn` is
     * the account's email once there is one. Returns {title, detail, warning, steps}; steps
     * is null when there is no join left to walk through.
     */
    function joinCardText(preview, screen, signedIn) {
        if (preview && preview.invalid) {
            return { title: 'This invite is no longer valid', warning: null, steps: null,
                detail: 'It expired, was cancelled, or was already used. Ask the person who invited you for a new link.' };
        }
        const handle = preview ? preview.handle : 'the organization';
        if (preview && preview.accepted) {
            // The preview is the same for everyone holding the link, so it cannot say who accepted.
            return { title: `The invite to ${handle} has been accepted`, warning: null, steps: null,
                detail: screen === 'signin' ? 'Sign in to see where it stands.' : `Unlock to see where it stands. ${handle} is under Orgs.` };
        }
        // The server names the inviter only by a display name or username, never an email.
        const title = preview && preview.inviter ? `${preview.inviter} invited you to join ${handle}`
            : `You have been invited to join ${preview ? handle : 'an organization'}`;
        let detail;
        if (screen === 'signin') {
            detail = (preview && preview.email ? `Sign in below with ${preview.email}.` : 'Sign in below.') +
                ' New to IronCrypto? Signing in creates your free account.';
        } else if (screen === 'create') {
            detail = `Create your master password, then unlock with it. You join ${handle} right after.`;
        } else {
            detail = `Unlock with your master password. You join ${handle} right after.`;
        }
        const warning = screen !== 'signin' && preview && signedIn && preview.email && !sameEmail(preview.email, signedIn)
            ? otherEmailText(handle, preview.email, signedIn) : null;
        return { title, detail, warning, steps: joinSteps(screen === 'signin' ? 'signin' : 'unlock') };
    }

    /**
     * The last step, on the Orgs screen: `invite` is GET /service2/org/invite/<id>, `inviter`
     * the inviter's name as the screen shows people, `signedIn` this account's email.
     */
    function joinOfferText(invite, inviter, signedIn) {
        const h = invite.handle;
        return {
            title: `${inviter} invited you to join ${h}`,
            detail: `Joining shares nothing of yours: you see the vaults ${h} gives you, next to your own. ` +
                'Join only if you expected this invite.',
            warning: invite.email && signedIn && !sameEmail(invite.email, signedIn) ? otherEmailText(h, invite.email, signedIn) : null,
            confirm: `Join ${h}`,
            steps: joinSteps('join'),
        };
    }

    /** Why a join link cannot go on: 'gone' (expired, cancelled, used), 'keys' or 'network'. */
    function joinProblemText(kind) {
        if (kind === 'gone') {
            return { title: 'This invite is no longer valid',
                detail: 'It expired, was cancelled, or was already used. Ask the person who invited you for a new link.' };
        }
        if (kind === 'keys') {
            return { title: 'Your security keys are not ready',
                detail: 'Joining needs your account\'s security keys. Open IronCrypto on your phone and unlock it once, then open the invite link again.' };
        }
        return { title: 'Could not open the invite', detail: 'Check your connection and open the invite link again.' };
    }

    /**
     * A join waiting for an admin, from `pending` in GET /service2/org/list. An admin's
     * client adds the member, so until one opens IronCrypto the org is not theirs to show.
     */
    function pendingJoinText(p) {
        if (!p.email_match) {
            return { pill: 'Needs approval', meta: 'Waiting for an admin to approve you',
                detail: `You joined while signed in with a different email than the invite was sent to, so an admin of ${p.handle} has to approve you first.` };
        }
        const inviter = p.inviter || 'an admin';
        return { pill: 'Waiting', meta: `Waiting for ${inviter} to add you`,
            detail: `This happens on its own the next time ${p.inviter ? inviter + ' or another admin' : 'an admin'} of ${p.handle} ` +
                `opens IronCrypto. ${p.handle} then appears here.` };
    }

    /** The note when waiting joins come through: `handles` of the orgs just joined. */
    function joinedText(handles) {
        const names = handles.length > 1 ? handles.slice(0, -1).join(', ') + ' and ' + handles[handles.length - 1] : handles[0];
        return `You are now a member of ${names}.`;
    }

    /**
     * The "Invite link ready" dialog, for an invite to `to` made at `url`. The inviter sends the
     * link from their own mail: the server never emails it, since it must not see the secret
     * after the #. `provider` is the account's auth_provider: 'google' opens a Gmail draft in a
     * new tab (as `signedIn`, the account's email, when there is one), anything else a mailto:
     * draft in the default email app. Both carry the link percent-encoded, so its # stays in the
     * body instead of ending the draft's own address. Returns {title, intro, linkHint, subject,
     * body, send: {label, hint, href, newTab}}.
     */
    function inviteReadyText(handle, to, url, provider, signedIn) {
        const subject = `Join ${handle} on IronCrypto`;
        const lines = [
            'Hi,',
            '',
            `I've invited you to join ${handle} on IronCrypto, so we can share passwords securely.`,
            '',
            'Open this link to join:',
            url,
            '',
            `Sign in with ${to} so you join right away. New to IronCrypto? Signing in creates your free account.`,
            '',
            `The link works once and expires in ${INVITE_DAYS} days.`,
        ];
        const body = lines.join('\n');
        const enc = encodeURIComponent;
        const gmail = provider === 'google';
        const href = gmail
            ? 'https://mail.google.com/mail/?' + (signedIn ? `authuser=${enc(signedIn)}&` : '') +
                `view=cm&fs=1&to=${enc(to)}&su=${enc(subject)}&body=${enc(body)}`
            // RFC 6068: a mailto: body breaks lines with CRLF, and the address may keep its @.
            : `mailto:${enc(to).replace(/%40/g, '@')}?subject=${enc(subject)}&body=${enc(lines.join('\r\n'))}`;
        return {
            title: 'Invite link ready',
            intro: `Send this link to ${to} yourself, by email or in a message. It works once and expires in ${INVITE_DAYS} days.`,
            linkHint: 'Anyone who has the link can ask to join, so send it only to them.',
            subject,
            body,
            send: {
                label: gmail ? 'Send with Gmail' : 'Send by email',
                hint: (gmail ? 'Opens a draft in Gmail.' : 'Opens a draft in your email app.') + ' Nothing is sent until you press Send.',
                href,
                newTab: gmail,
            },
        };
    }

    return {
        LedgerError, ProofError,
        roleLabel, planLabel, orgSummary, problemText, inviteStatus, admitText, goneMemberText, adminLeaveText, regrantBlockedText,
        joinSteps, joinCardText, joinOfferText, joinProblemText, pendingJoinText, joinedText, inviteReadyText,
        fieldsFromPersonal, sameLogin, addFromVaultText, addedText, addFailedText, unknownItemText,
        vaultMeta, membersIntro, itemIntro, deleteItemText, itemConflictText, deleteVaultText, deleteOrgText, deleteOrgMatches,
        orgMenuItems, vaultMenuItems,
        itemKind, editedFields, itemTitle, linkFieldsFromItem, canSendLink,
        entryBytes, makeEntry, parseEntry, verifyLedger, isAdmin, wasRemoved, unusable, lapsed, approvalReason,
        stateToJson, stateFromJson, sealState, openState,
        createOrg, appendEntry, roleEntry, removeEntry, closeEntry,
        inviteKey, inviteMessage, joinUrl, parseJoinLink, createInvite, acceptInvite, admit, confirmJoin, ownPlace, checkOwnJoin,
        grantContext, makeGrant, openGrant, createVault, grantees, missingGrants, regrants, removeSteps, vaultName, sealItem, openItem,
        // for tests
        _wrapUnderDek: wrapUnderDek, _seal32: seal32, _open32: open32,
    };
})();

if (typeof module !== 'undefined') module.exports = IcOrgs;
