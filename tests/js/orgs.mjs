// Runs app/static/js/ic-orgs.js against tests/vectors/org_v1.json and through a
// full org flow between fresh accounts, including what a server could try.
// Invoked by tests/test_identity_js.py; also runnable directly:
//   node tests/js/orgs.mjs
//   node tests/js/orgs.mjs --emit-flow   prints requests for tests/test_orgs_js.py
// Prints one line per check and exits non-zero on any failure.

import fs from 'fs';
import path from 'path';
import { createRequire } from 'module';
import { fileURLToPath } from 'url';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const I = require(path.join(here, '../../js/ic-identity.js'));
const O = require(path.join(here, '../../js/ic-orgs.js'));
const V = JSON.parse(fs.readFileSync(path.join(here, '../../vectors/org_v1.json')));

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
async function throws(cls, fn) {
    try { await fn(); return false; } catch (err) { return err instanceof cls; }
}

// A vector person as an unlocked identity, and as the server describes them.
function vecIdentity(p) {
    const keys = I.parseIdentityPub(I.fromB64(p.identity_pub_b64));
    return { identityId: keys.identityId, encPub: keys.encPub, sigPub: keys.sigPub, encD: I.fromHex(p.enc_d), sigD: I.fromHex(p.sig_d) };
}
const vecPerson = (p) => ({ acc_id: p.acc_id, identity_id: p.identity_id, identity_pub: p.identity_pub_b64, identity_sig: p.identity_sig_b64 });
// What an invite row carries besides the signature: what the inviter signed (IC-069, IC-070).
const signedFields = (inv) => ({ email: inv.email, expires_at: inv.expires_at, sealed_to: inv.sealed_to });
const alice = vecIdentity(V.alice);
const bob = vecIdentity(V.bob);
const A = V.alice.acc_id;
const B = V.bob.acc_id;

if (process.argv.includes('--emit-flow')) {
    await emitFlow();
    process.exit(0);
}

// --- More menus (web, PRJ-028) ---

const actions = (items) => items.map((i) => i.action + (i.danger ? '!' : '')).join(',');

await check('the org More menu: an owner deletes, a sole owner cannot leave', async () =>
    actions(O.orgMenuItems('owner', 1)) === 'delete!'
    && actions(O.orgMenuItems('owner', 2)) === 'leave,delete!'
    && O.orgMenuItems('owner', 2).map((i) => i.label).join('|') === 'Leave organization|Delete organization');

await check('the org More menu: admins and members leave and never delete', async () =>
    actions(O.orgMenuItems('admin', 1)) === 'leave' && actions(O.orgMenuItems('member', 1)) === 'leave');

await check('no org More menu for someone not in the ledger', async () =>
    O.orgMenuItems(undefined, 1).length === 0 && O.orgMenuItems(null, 2).length === 0);

await check('the vault More menu: owners and admins delete, members get no menu', async () =>
    actions(O.vaultMenuItems('owner')) === 'delete!' && actions(O.vaultMenuItems('admin')) === 'delete!'
    && O.vaultMenuItems('owner')[0].label === 'Delete vault' && O.vaultMenuItems('member').length === 0);

await check('Delete Organization is enabled only once the typed name matches', async () =>
    !O.deleteOrgMatches('', 'smith_family') && !O.deleteOrgMatches('smith', 'smith_family')
    && !O.deleteOrgMatches('smith_family2', 'smith_family')
    && O.deleteOrgMatches('smith_family', 'smith_family') && O.deleteOrgMatches('  Smith_Family ', 'smith_family')
    && !O.deleteOrgMatches('', ''));

// --- Vectors ---

await check('entry bytes match', async () => {
    const pub = I.identityPub(alice.identityId, alice.encPub, alice.sigPub);
    const raw = O.entryBytes(I.fromHex(V.org_id), 0, new Uint8Array(32), 'create', [V.handle, A, pub], A);
    return I.b64(raw) === V.ledger[0].entry;
});

await check('ledger verifies to the vector state', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);
    return s.seq === 2 && s.head === V.ledger[2].hash && s.handle === 'acme'
        && s.members[A].role === 'owner' && s.members[B].role === 'owner' && s.members[B].inviteId === V.invite_id;
});

await check('incremental: continuing a verified state', async () => {
    const s1 = await O.verifyLedger(V.org_id, V.ledger.slice(0, 2));
    const s2 = await O.verifyLedger(V.org_id, V.ledger.slice(2), O.stateFromJson(JSON.parse(JSON.stringify(O.stateToJson(s1)))), 2);
    return s2.head === V.ledger[2].hash;
});

await check('saved state round-trips under the DEK, and only for its org', async () => {
    const dek = crypto.getRandomValues(new Uint8Array(32));
    const s = await O.verifyLedger(V.org_id, V.ledger);
    const sealed = await O.sealState(dek, s, { confirmed: true });
    const back = await O.openState(dek, V.org_id, sealed);
    let other = false;
    try { await O.openState(dek, 'ff'.repeat(16), sealed); } catch (e) { other = true; }
    return back.state.head === s.head && back.extra.confirmed === true && other
        && back.state.members[B].sigPub.length === 65;
});

await check('admin opens e_secret', async () => {
    const ctx = I.enc('ic-invite-secret-v1', I.fromHex(V.org_id), I.fromHex(V.invite_id), A);
    return I.hex(await I.openSeal(alice, I.fromB64(V.invite.e_secret_alice_b64), ctx)) === V.invite.secret;
});

await check('invitee makes proof_member', async () => {
    const link = O.parseJoinLink(V.invite.link);
    const body = await O.acceptInvite(link, V.org_id, B, bob, I.fromHex(V.invite.dek));
    return body.proof_member === V.invite.proof_member_b64 && body.invite_id === V.invite_id;
});

// The vector invite as an admin's client receives it from GET /service2/org/<id>/invites.
const vecRow = (over) => Object.assign({ invite_id: V.invite_id, e_secret: V.invite.e_secret_alice_b64,
    proof_member: V.invite.proof_member_b64, acceptor: vecPerson(V.bob), inviter: V.invite.inviter,
    invite_sig: V.invite.invite_sig_b64, email_match: true, ...signedFields(V.invite) }, over || {});

await check('the invite message matches and alice\'s invite signature verifies (IC-058)', async () => {
    const msg = O.inviteMessage(I.fromHex(V.org_id), I.fromHex(V.invite_id), V.invite.inviter, I.fromB64(V.invite.secret_hash_b64),
        V.invite.email, V.invite.expires_at, V.invite.sealed_to);
    return I.b64(msg) === V.invite.invite_message_b64
        && await I.verifyRaw(alice.sigPub, msg, I.fromB64(V.invite.invite_sig_b64));
});

await check('admin checks proof_member', async () => {
    const s0 = await O.verifyLedger(V.org_id, V.ledger.slice(0, 1));
    const row = vecRow();
    const out = await O.admit(s0, row, A, alice);
    return out.upload.invite_id === V.invite_id && out.member.accId === B;
});

await check('invitee confirms proof_admin', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);
    const myInvite = { invite_id: V.invite_id, proof_admin: V.invite.proof_admin_b64, e_member_secret: V.invite.e_member_secret_b64, admitted_seq: 1 };
    return O.confirmJoin(s, V.ledger, myInvite, B, I.fromHex(V.invite.dek));
});

await check('member opens the grant, vault name and item', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);
    const vk = await O.openGrant(s, { vault_id: V.vault_id, ...V.grant }, B, bob);
    const name = await O.vaultName(V.org_id, { vault_id: V.vault_id, e_name: V.vault.e_name }, vk);
    const item = await O.openItem({ vault_id: V.vault_id, item_uid: V.item_uid, kv: 1, e_item_key: V.item.e_item_key, e_data: V.item.e_data }, vk);
    return I.hex(vk) === V.grant.vk && name === V.vault.name && I.hex(item.ik) === V.item.ik
        && JSON.stringify(item.fields) === JSON.stringify(V.item.fields);
});

// --- Item types (org-crypto-design section 6) ---

await check('item kinds: no type is a login, a type this version does not know is unknown', async () =>
    V.item_types.kinds.every((c) => O.itemKind(c.fields) === c.kind) && O.itemKind(V.item.fields) === 'login'
        && O.itemKind({ type: { name: 'login' } }) === 'unknown');

await check('an item of an unknown type opens with every field, nested ones too', async () => {
    const u = V.item_types.unknown_item;
    const s = await O.verifyLedger(V.org_id, V.ledger);
    const vk = await O.openGrant(s, { vault_id: V.vault_id, ...V.grant }, B, bob);
    const item = await O.openItem({ vault_id: V.vault_id, item_uid: u.item_uid, kv: u.kv, e_item_key: u.e_item_key, e_data: u.e_data }, vk);
    return I.hex(item.ik) === u.ik && JSON.stringify(item.fields) === JSON.stringify(u.fields)
        && O.itemKind(item.fields) === 'unknown';
});

await check('an edit keeps the fields the form does not show, through a seal and open', async () => {
    const e = V.item_types.edit;
    const saved = O.editedFields(e.opened, e.form);
    const vk = I.fromHex(V.grant.vk);
    const sealed = await O.sealItem(V.org_id, V.vault_id, 1, vk, saved, { item_uid: V.item_uid, version: 3, ik: I.fromHex(V.item.ik) });
    const reopened = await O.openItem(sealed.upload, vk);
    const fresh = O.editedFields({}, { title: 'New', pwd: 'p' });
    return JSON.stringify(saved) === JSON.stringify(e.saved) && JSON.stringify(reopened.fields) === JSON.stringify(e.saved)
        && reopened.fields.totp === e.opened.totp && reopened.fields.tags[0] === 'office' && reopened.fields.pwd === e.form.pwd
        && JSON.stringify(fresh) === '{"title":"New","pwd":"p"}' && fresh.type === undefined;
});

await check('an edit keeps a field named __proto__ as a field', async () => {
    const opened = JSON.parse('{"title":"T","__proto__":{"x":1}}');
    const saved = O.editedFields(opened, { title: 'U' });
    return JSON.stringify(saved) === '{"title":"U","__proto__":{"x":1}}' && Object.getPrototypeOf(saved) === Object.prototype;
});

await check('an item of an unknown type is listed by its title and shown read-only', async () => {
    const t = O.unknownItemText(V.item_types.unknown_item.fields);
    const labels = (f) => O.unknownItemText(f).rows.map((r) => r.label).join(',');
    return t.title === 'Company card' && t.meta === 'View only in this version'
        && t.intro === 'This version of IronCrypto can show this item but not change it. Update IronCrypto to edit it.'
        && t.close === 'Close' && t.copied === 'Copied'
        && JSON.stringify(t.rows) === JSON.stringify([
            { label: 'Cardholder', value: 'Acme Ltd' },
            { label: 'Number', value: '4111111111111111' },
            { label: 'Expiry', value: '{"month":12,"year":2029}' },
        ])
        && labels({ type: 'x', api_key: 'k', baseUrl: 'u', pwd: 'p', username: 'n', url: 'w', notes: 'z' })
            === 'Api key,Base url,Password,Username or email,Website,Notes'
        && labels({ type: 'x', constructor: 'c', count: 0, on: false, gone: null }) === 'Constructor,Count,On'
        && O.unknownItemText({ type: 'x', title: 7 }).title === 'Untitled';
});

await check('an item is listed by a title only when it is text', async () =>
    O.itemTitle({ title: 'Wifi' }) === 'Wifi' && O.itemTitle({ title: 7 }) === '' && O.itemTitle({}) === '');

await check('parses join links', async () => {
    const l = O.parseJoinLink(V.invite.link);
    const r = O.parseJoinLink(`https://www.ironcrypto.com/?join=${V.invite_id}#${V.invite.secret_b64url}`);
    return l.inviteId === V.invite_id && l.secret === V.invite.secret_b64url && r.inviteId === l.inviteId
        && O.joinUrl('https://www.ironcrypto.com/', I.fromHex(V.invite_id), I.fromHex(V.invite.secret)) === V.invite.link
        && O.parseJoinLink('/join/' + V.invite_id) === null && O.parseJoinLink('/join/XYZ#' + V.invite.secret_b64url) === null;
});

// --- What a server could try against the vector ledger ---

function tamper(rows, i, fn) {
    const copy = rows.map((r) => Object.assign({}, r));
    fn(copy[i]);
    return copy;
}

await check('a flipped signature is refused', async () => throws(O.LedgerError, () =>
    O.verifyLedger(V.org_id, tamper(V.ledger, 1, (r) => { const s = I.fromB64(r.sig); s[5] ^= 1; r.sig = I.b64(s); }))));

await check('a flipped signature on the newest entry is refused', async () => throws(O.LedgerError, () =>
    O.verifyLedger(V.org_id, tamper(V.ledger, 2, (r) => { const s = I.fromB64(r.sig); s[5] ^= 1; r.sig = I.b64(s); }))));

await check('an entry in an admin\'s name signed by another key is refused', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);
    const mallory = (await I.create(new Uint8Array(32))).identity;
    const e = await O.appendEntry(s, 'remove', [B], A, mallory);  // chained correctly, names alice as signer
    return throws(O.LedgerError, () => O.verifyLedger(V.org_id, [{ entry: e.entry, sig: e.sig }], s, 3));
});

await check('a dropped entry is refused', async () => throws(O.LedgerError, () =>
    O.verifyLedger(V.org_id, [V.ledger[0], V.ledger[2]])));

await check('reordered entries are refused', async () => throws(O.LedgerError, () =>
    O.verifyLedger(V.org_id, [V.ledger[1], V.ledger[0]])));

await check('a ledger for another org is refused', async () => throws(O.LedgerError, () =>
    O.verifyLedger('ff'.repeat(16), V.ledger)));

await check('rollback below a seen state is refused', async () => {
    const seen = await O.verifyLedger(V.org_id, V.ledger);
    return throws(O.LedgerError, () => O.verifyLedger(V.org_id, [], seen, 1));
});

await check('a fork of a seen state is refused', async () => {
    const seen = await O.verifyLedger(V.org_id, V.ledger.slice(0, 2));
    // seq 2 signed properly but chained to a different head
    const forged = await O.makeEntry(I.fromHex(V.org_id), 2, new Uint8Array(32).fill(7), 'role', [B, 'owner'], A, alice);
    return throws(O.LedgerError, () => O.verifyLedger(V.org_id, [{ entry: forged.entry, sig: forged.sig }], seen, 2));
});

await check('a non-admin cannot add', async () => {
    const s1 = await O.verifyLedger(V.org_id, V.ledger.slice(0, 2));  // bob is a member at seq 1
    const mallory = (await I.create(new Uint8Array(32))).identity;
    const e = await O.appendEntry(s1, 'add', ['s9', I.identityPub(mallory.identityId, mallory.encPub, mallory.sigPub), 'member', new Uint8Array(16)], B, bob);
    return throws(O.LedgerError, () => O.verifyLedger(V.org_id, [...V.ledger.slice(0, 2), { entry: e.entry, sig: e.sig }]));
});

// --- IC-068: an invite admits once ---

const R = V.replayed_invite;
const afterRemove = [...V.ledger, R.remove];  // bob removed at seq 3; his invite was used at seq 1

await check('a used invite replayed after a removal is refused at its add (IC-068)', async () => {
    const s = await O.verifyLedger(V.org_id, afterRemove);
    try {
        await O.verifyLedger(V.org_id, [...afterRemove, R.replay]);
        return false;
    } catch (e) {
        return s.seq === 3 && !s.members[B] && e instanceof O.LedgerError && e.message === 'add with an invite already used or closed';
    }
});

await check('someone removed and let back in with a new invite is accepted (IC-068)', async () => {
    const s = await O.verifyLedger(V.org_id, [...afterRemove, R.fresh]);
    return s.seq === 4 && s.head === R.fresh.hash && s.members[B].inviteId === R.fresh_invite_id
        && O.wasRemoved(await O.verifyLedger(V.org_id, afterRemove), B) && !O.wasRemoved(s, B) && !O.wasRemoved(s, A);
});

await check('a saved state remembers the invites used, so a replay after it is refused too (IC-068)', async () => {
    const dek = crypto.getRandomValues(new Uint8Array(32));
    const s = await O.verifyLedger(V.org_id, afterRemove);
    const back = (await O.openState(dek, V.org_id, await O.sealState(dek, s, { confirmed: true }))).state;
    return await throws(O.LedgerError, () => O.verifyLedger(V.org_id, [R.replay], back, 4))
        && (await O.verifyLedger(V.org_id, [R.fresh], back, 4)).head === R.fresh.hash;
});

await check('a state saved without the invites used is not built on (IC-068)', async () => {
    const json = O.stateToJson(await O.verifyLedger(V.org_id, afterRemove));
    delete json.usedInvites;
    return throws(O.LedgerError, () => O.stateFromJson(json));
});

await check('an admin refuses to admit with an invite the ledger already used (IC-068)', async () => {
    const s = await O.verifyLedger(V.org_id, afterRemove);
    try {
        await O.admit(s, vecRow(), A, alice);
        return false;
    } catch (e) {
        return e instanceof O.ProofError && e.message === 'this invite was already used or closed';
    }
});

await check('someone who was removed waits for an admin, even from the invited email (IC-068)', async () => {
    const row = { acceptor: { acc_id: B }, email_match: true, admitted_seq: null };
    const s = await O.verifyLedger(V.org_id, afterRemove);
    return O.inviteStatus(row, { wasRemoved: true }).state === 'approve'
        && O.inviteStatus(row, {}).state === 'joining'
        && O.inviteStatus(row, { refused: true, wasRemoved: true }).state === 'refused'
        && O.inviteStatus(row, { stillListed: true, wasRemoved: true }).state === 'listed'
        && O.approvalReason(s, { ...row, expires_at: V.invite.expires_at }, 0) === 'removed';
});

await check('server-swapped acceptor keys fail proof_member', async () => {
    const s0 = await O.verifyLedger(V.org_id, V.ledger.slice(0, 1));
    const mallory = await I.create(new Uint8Array(32));
    const swapped = { acc_id: B, identity_id: mallory.upload.identity_id, identity_pub: mallory.upload.identity_pub, identity_sig: mallory.upload.identity_sig };
    return throws(O.ProofError, () => O.admit(s0, vecRow({ acceptor: swapped }), A, alice));
});

// IC-058: the secret reaches an admin in an anonymous seal, which a server can make itself.
await check('an invite the server sealed itself is refused, signed or not (IC-058)', async () => {
    const s0 = await O.verifyLedger(V.org_id, V.ledger.slice(0, 1));
    const srv = await I.create(new Uint8Array(32));
    const orgB = I.fromHex(V.org_id);
    const inviteId = I.fromHex('99'.repeat(16));
    const secret = new Uint8Array(32).fill(9);
    const eSecret = await I.seal(alice.encPub, secret, I.enc('ic-invite-secret-v1', orgB, inviteId, A));
    const k = await O.inviteKey(secret, orgB, inviteId);
    const proof = new Uint8Array(await crypto.subtle.sign('HMAC', k, I.enc('ic-join-member-v1', orgB, inviteId, 'sX',
        I.identityPub(srv.identity.identityId, srv.identity.encPub, srv.identity.sigPub))));
    const forged = { invite_id: I.hex(inviteId), e_secret: I.b64(eSecret), proof_member: I.b64(proof), email_match: true,
                     acceptor: { acc_id: 'sX', ...srv.upload }, inviter: A, email: 'x@example.com', expires_at: 1, sealed_to: [A] };
    const serverSigned = Object.assign({}, forged, { inviter: 'sX', invite_sig: I.b64(await I.signRaw(srv.identity.sigD,
        srv.identity.sigPub, O.inviteMessage(orgB, inviteId, 'sX', new Uint8Array(await crypto.subtle.digest('SHA-256', secret)),
            forged.email, forged.expires_at, forged.sealed_to))) });
    const realSigOtherSecret = Object.assign({}, forged, { invite_sig: V.invite.invite_sig_b64 });
    return await throws(O.ProofError, () => O.admit(s0, forged, A, alice))
        && await throws(O.ProofError, () => O.admit(s0, serverSigned, A, alice))
        && await throws(O.ProofError, () => O.admit(s0, realSigOtherSecret, A, alice));
});

await check('an invite made by someone who is not an admin is refused (IC-058)', async () => {
    const s1 = await O.verifyLedger(V.org_id, V.ledger.slice(0, 2));  // bob is only a member at seq 1
    const orgB = I.fromHex(V.org_id);
    const secret = I.fromHex(V.invite.secret);
    const bobSig = await I.signRaw(bob.sigD, bob.sigPub, O.inviteMessage(orgB, I.fromHex(V.invite_id), B,
        new Uint8Array(await crypto.subtle.digest('SHA-256', secret)), V.invite.email, V.invite.expires_at, V.invite.sealed_to));
    return throws(O.ProofError, () => O.admit(s1, vecRow({ inviter: B, invite_sig: I.b64(bobSig) }), A, alice));
});

await check('a wrong proof_admin is refused', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);
    const myInvite = { invite_id: V.invite_id, proof_admin: V.invite.proof_member_b64, e_member_secret: V.invite.e_member_secret_b64, admitted_seq: 1 };
    return throws(O.ProofError, () => O.confirmJoin(s, V.ledger, myInvite, B, I.fromHex(V.invite.dek)));
});

// A server inventing an org around a member (security review, 2026-10-28). It holds an
// identity of its own, so it can sign a create entry, add the member's public keys, and seal
// vault keys to them; or name the member with its own keys. checkOwnJoin is what refuses it.

async function inventedOrg(memberAsCreator) {
    const server = (await I.create(new Uint8Array(32))).identity;
    const created = await O.createOrg('acme', memberAsCreator ? B : 'sX', server);
    const rows = [{ seq: 0, entry: created.entry, sig: created.sig }];
    if (!memberAsCreator) {
        const s0 = await O.verifyLedger(created.org_id, rows);
        const add = await O.appendEntry(s0, 'add', [B, I.identityPub(bob.identityId, bob.encPub, bob.sigPub), 'member',
            new Uint8Array(16)], 'sX', server);
        rows.push({ seq: 1, entry: add.entry, sig: add.sig });
    }
    return { state: await O.verifyLedger(created.org_id, rows), rows };
}
const vecInvite = () => ({ invite_id: V.invite_id, proof_admin: V.invite.proof_admin_b64,
    e_member_secret: V.invite.e_member_secret_b64, admitted_seq: 1 });
const dekB = () => I.fromHex(V.invite.dek);

// IC-059: a device with no saved state gets a ledger the server signed itself, with bob added at
// his real seq and invite and alice's real keys made an admin, and the real add row on refetch.
await check('an org the server made up, paired with the real add row, is refused (IC-059)', async () => {
    const server = (await I.create(new Uint8Array(32))).identity;
    const created = await O.createOrg('acme', 'sX', server, I.fromHex(V.org_id));
    const rows = [{ seq: 0, entry: created.entry, sig: created.sig }];
    let s = await O.verifyLedger(V.org_id, rows);
    let e = await O.appendEntry(s, 'add', [B, I.identityPub(bob.identityId, bob.encPub, bob.sigPub), 'admin', I.fromHex(V.invite_id)], 'sX', server);
    rows.push({ seq: 1, entry: e.entry, sig: e.sig });
    s = await O.verifyLedger(V.org_id, rows);
    e = await O.appendEntry(s, 'add', [A, I.identityPub(alice.identityId, alice.encPub, alice.sigPub), 'admin', new Uint8Array(16)], 'sX', server);
    rows.push({ seq: 2, entry: e.entry, sig: e.sig });
    s = await O.verifyLedger(V.org_id, rows);
    return throws(O.ProofError, () => O.checkOwnJoin(s, B, bob, vecInvite(), false, dekB(), async (seq) => V.ledger.filter((r) => r.seq >= seq)));
});

await check('an org the server made up, with the proof of admission withheld, is refused', async () => {
    const { state, rows } = await inventedOrg(false);
    return throws(O.ProofError, () => O.checkOwnJoin(state, B, bob, null, false, dekB(), async () => rows));
});

await check('an org naming this account with the server\'s keys is refused', async () => {
    const { state, rows } = await inventedOrg(true);
    try {
        await O.checkOwnJoin(state, B, bob, null, false, dekB(), async () => rows);
        return false;
    } catch (e) {
        return e instanceof O.ProofError && e.keysChanged === true;
    }
});

await check('an org that does not list this account is refused', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger.slice(0, 1));
    return throws(O.ProofError, () => O.checkOwnJoin(s, B, bob, vecInvite(), false, dekB(), async () => V.ledger));
});

await check('a proof of admission for another add is refused', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);
    return throws(O.ProofError, () => O.checkOwnJoin(s, B, bob, { ...vecInvite(), admitted_seq: 2 }, false, dekB(), async () => V.ledger));
});

await check('the creator needs no invite; an admitted member checks theirs once', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);
    const creator = await O.checkOwnJoin(s, A, alice, null, false, null, null);
    const admitted = await O.checkOwnJoin(s, B, bob, vecInvite(), false, dekB(), async () => V.ledger);
    const again = await O.checkOwnJoin(s, B, bob, null, true, null, null);  // confirmed on this device before
    const { state } = await inventedOrg(true);
    const keysStillChecked = await throws(O.ProofError, () => O.checkOwnJoin(state, B, bob, null, true, null, null));
    return creator === 'creator' && admitted === 'admitted' && again === 'admitted' && keysStillChecked;
});

await check('a member whose keys changed is told so', async () => {
    const e = Object.assign(new O.ProofError('keys'), { keysChanged: true });
    const t = O.problemText(e);
    return t.title === 'Your security keys changed' && t.retry === false && t.detail.includes('new invite');
});

await check('a grant not signed by an admin is refused', async () => {
    const s1 = await O.verifyLedger(V.org_id, V.ledger.slice(0, 2));  // bob is only a member here
    const g = await O.makeGrant(V.org_id, V.vault_id, 1, B, bob.encPub, new Uint8Array(32), bob);
    return throws(O.ProofError, () => O.openGrant(s1, { vault_id: V.vault_id, kv: 1, granted_by: B, ...g }, B, bob));
});

await check('a grant re-signed by a server key is refused', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);
    const server = (await I.create(new Uint8Array(32))).identity;
    const g = await O.makeGrant(V.org_id, V.vault_id, 1, B, bob.encPub, new Uint8Array(32), server);
    return throws(O.ProofError, () => O.openGrant(s, { vault_id: V.vault_id, kv: 1, granted_by: A, ...g }, B, bob));
});

await check('an item whose contents are not a JSON object does not open (IC-062)', async () => {
    const vk = I.fromHex(V.grant.vk);
    const results = [];
    for (const json of ['null', '[1]', '7', '"x"']) {
        const ik = new Uint8Array(32).fill(3);
        const uid = 'c1'.repeat(16);
        const item = { vault_id: V.vault_id, item_uid: uid, kv: 1,
            e_item_key: await O._seal32(vk, ik, I.enc('ic-itemkey-v1', I.fromHex(V.vault_id), new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]), I.fromHex(uid))),
            e_data: await O._seal32(ik, new TextEncoder().encode(json), I.enc('ic-item-v1', I.fromHex(V.vault_id), I.fromHex(uid))) };
        try { await O.openItem(item, vk); results.push(false); } catch (err) { results.push(true); }
    }
    return results.every(Boolean);
});

await check('an item moved to another uid does not open', async () => {
    const vk = I.fromHex(V.grant.vk);
    try {
        await O.openItem({ vault_id: V.vault_id, item_uid: 'b0'.repeat(16), kv: 1, e_item_key: V.item.e_item_key, e_data: V.item.e_data }, vk);
        return false;
    } catch (err) { return true; }
});

// --- IC-069: everyone an invite's secret is sealed to must still be an admin ---

const H = V.invite_holders;
const holderRow = (over) => Object.assign({ invite_id: H.invite.invite_id, e_secret: H.invite.e_secret_alice_b64,
    proof_member: H.invite.proof_member_b64, acceptor: vecPerson(V.carol), inviter: A, invite_sig: H.invite.invite_sig_b64,
    email_match: true, ...signedFields(H.invite) }, over || {});

await check('the invite message with two admins matches the vector (IC-069)', async () => {
    const msg = O.inviteMessage(I.fromHex(V.org_id), I.fromHex(H.invite.invite_id), A, I.fromB64(H.invite.secret_hash_b64),
        H.invite.email, H.invite.expires_at, H.invite.sealed_to);
    return I.b64(msg) === H.invite.invite_message_b64 && await I.verifyRaw(alice.sigPub, msg, I.fromB64(H.invite.invite_sig_b64));
});

await check('an invite whose secret every admin still holds admits (IC-069)', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);
    const out = await O.admit(s, holderRow(), A, alice);
    return out.member.accId === V.carol.acc_id && !O.unusable(s, holderRow());
});

await check('an invite sealed to an admin since removed or demoted admits no one (IC-069)', async () => {
    const msg = 'someone this invite was shared with is no longer an admin';
    const refused = async (rows) => {
        const s = await O.verifyLedger(V.org_id, rows);
        try { await O.admit(s, holderRow(), A, alice); return false; } catch (e) {
            return e instanceof O.ProofError && e.message === msg && O.unusable(s, holderRow());
        }
    };
    return await refused([...V.ledger, H.remove]) && await refused([...V.ledger, H.demote]);
});

await check('a server that drops the removed admin from the list breaks the signature (IC-069)', async () => {
    const s = await O.verifyLedger(V.org_id, [...V.ledger, H.remove]);
    return throws(O.ProofError, () => O.admit(s, holderRow({ sealed_to: [A] }), A, alice));
});

// --- IC-070: an invite ends in the ledger, and its email and expiry are signed ---

const C = V.closed_invite;

await check('closeEntry makes the vector close entry (IC-070)', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);
    const e = await O.closeEntry(s, H.invite.invite_id, A, alice);
    return e.entry === C.close.entry && (await O.verifyLedger(V.org_id, [C.close], s, 3)).usedInvites.has(H.invite.invite_id);
});

await check('a closed invite admits no one, also from a saved state (IC-070)', async () => {
    const dek = crypto.getRandomValues(new Uint8Array(32));
    const s = await O.verifyLedger(V.org_id, [...V.ledger, C.close]);
    const back = (await O.openState(dek, V.org_id, await O.sealState(dek, s, {}))).state;
    const refused = async (st) => {
        try { await O.admit(st, holderRow(), A, alice); return false; } catch (e) {
            return e instanceof O.ProofError && e.message === 'this invite was already used or closed';
        }
    };
    return await refused(s) && await refused(back);
});

await check('a close of a used invite, or one a member signs, breaks the ledger (IC-070)', async () => {
    const msg = async (rows) => { try { await O.verifyLedger(V.org_id, rows); return null; } catch (e) {
        return e instanceof O.LedgerError ? e.message : 'not a LedgerError'; } };
    return await msg([...V.ledger, C.close_used]) === 'close of an invite already used or closed'
        && await msg([...V.ledger.slice(0, 2), C.close_by_member]) === 'close signed by a non-admin';
});

await check('a server cannot change an invite\'s email or extend it (IC-070)', async () => {
    const s0 = await O.verifyLedger(V.org_id, V.ledger.slice(0, 1));
    return await throws(O.ProofError, () => O.admit(s0, vecRow({ email: 'eve@example.com' }), A, alice))
        && await throws(O.ProofError, () => O.admit(s0, vecRow({ expires_at: V.invite.expires_at + 86400 }), A, alice));
});

await check('an invite made before the email, expiry and holders were signed is refused (IC-069, IC-070)', async () => {
    const s0 = await O.verifyLedger(V.org_id, V.ledger.slice(0, 1));
    const old = vecRow({ sealed_to: undefined, expires_at: undefined });
    return await throws(O.ProofError, () => O.admit(s0, old, A, alice)) && O.unusable(s0, old);
});

await check('a join after its signed expiry waits for an admin, who can still admit (IC-070)', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);
    const row = holderRow();
    const at = H.invite.expires_at;
    const out = await O.admit(s, row, A, alice);  // admit leaves the expiry to the caller: an admin may still say yes
    return O.approvalReason(s, row, at - 1) === null && O.approvalReason(s, row, at) === 'lapsed'
        && O.approvalReason(s, { ...row, email_match: false }, at) === 'email'
        && !O.lapsed(row, at - 1) && O.lapsed(row, at) && O.lapsed({}, 0)
        && O.inviteStatus(row, { lapsed: true }).state === 'approve'
        && O.inviteStatus({ ...row, acceptor: null }, { lapsed: true }).state === 'expired'
        && O.inviteStatus(row, { unusable: true, lapsed: true }).state === 'refused'
        && out.member.accId === V.carol.acc_id;
});

// --- A full flow between fresh accounts ---

await check('fresh org: create, invite, accept, admit, confirm, vault, item', async () => {
    const dekA = crypto.getRandomValues(new Uint8Array(32));
    const dekB = crypto.getRandomValues(new Uint8Array(32));
    const ann = (await I.create(dekA)).identity;
    const ben = await I.create(dekB);
    const rows = [];
    const created = await O.createOrg('team', 'sA', ann);
    rows.push({ seq: 0, entry: created.entry, sig: created.sig });
    let s = await O.verifyLedger(created.org_id, rows);

    const inv = await O.createInvite(s, 'ben@example.com', 'https://www.ironcrypto.com', 'sA', ann);
    const link = O.parseJoinLink(inv.url);
    const accepted = await O.acceptInvite(link, s.orgId, 'sB', ben.identity, dekB);
    const row = { invite_id: inv.upload.invite_id, e_secret: inv.upload.e_secrets.sA, proof_member: accepted.proof_member,
                  acceptor: { acc_id: 'sB', ...ben.upload }, inviter: 'sA', invite_sig: inv.upload.invite_sig,
                  ...signedFields(inv.upload) };
    const week = Math.floor(Date.now() / 1000) + 7 * 86400;
    if (JSON.stringify(inv.upload.sealed_to) !== '["sA"]' || Math.abs(inv.upload.expires_at - week) > 5) return false;
    const admitted = await O.admit(s, row, 'sA', ann);
    rows.push({ seq: 1, entry: admitted.upload.entry, sig: admitted.upload.sig });
    s = await O.verifyLedger(s.orgId, rows.slice(1), s, 1);
    if (I.hex(admitted.head) !== s.head) return false;
    await O.confirmJoin(s, rows, { invite_id: inv.upload.invite_id, proof_admin: admitted.upload.proof_admin,
                                   e_member_secret: accepted.e_member_secret, admitted_seq: 1 }, 'sB', dekB);

    const vault = await O.createVault(s, 'Shared', [{ accId: 'sA', encPub: ann.encPub }, { accId: 'sB', encPub: s.members.sB.encPub }], 'sA', ann);
    const g = vault.upload.grants.find((x) => x.acc_id === 'sB');
    const vk = await O.openGrant(s, { vault_id: vault.upload.vault_id, kv: 1, granted_by: 'sA', ...g }, 'sB', ben.identity);
    const sealed = await O.sealItem(s.orgId, vault.upload.vault_id, 1, vault.vk, { title: 'Wifi', pwd: 'x' });
    const opened = await O.openItem(sealed.upload, vk);
    const edited = await O.sealItem(s.orgId, vault.upload.vault_id, 1, vk, { title: 'Wifi', pwd: 'y' },
                                     { item_uid: sealed.upload.item_uid, version: 1, ik: opened.ik });
    const reopened = await O.openItem(edited.upload, vault.vk);
    return opened.fields.title === 'Wifi' && reopened.fields.pwd === 'y' && edited.upload.version === 1
        && await O.vaultName(s.orgId, vault.upload, vk) === 'Shared';
});

// --- For tests/test_orgs_js.py: the requests a web client would send, so the server's checks run on them ---

// --- Screen text ---

await check('role and plan labels', async () =>
    O.roleLabel('owner') === 'Owner' && O.roleLabel('admin') === 'Admin' && O.roleLabel('member') === 'Member'
    && O.roleLabel(undefined) === 'Member' && O.planLabel('free') === 'Free plan' && O.planLabel('team') === 'Team plan');

await check('org summary line', async () =>
    O.orgSummary('owner', 'free') === 'Owner · Free plan'
    && O.orgSummary('member', 'free', { members: 2, memberCap: 5, vaults: 1, vaultCap: 3 })
        === 'Member · Free plan · 2 of 5 members · 1 of 3 vaults');

// The sandbox served every ledger read as an error (2026-10-27) and the screen showed
// nothing: a load failure must have words and a retry, a verification failure no retry.
await check('a failed load says so and offers a retry', async () => {
    const p = O.problemText(new Error('Unexpected status: 500'));
    return p.retry === true && p.title === 'Could not load this organization' && p.detail.length > 0;
});
await check('a failed verification says so and offers no retry', async () =>
    [new O.LedgerError('fork'), new O.ProofError('bad grant')].every((e) => {
        const p = O.problemText(e);
        return p.retry === false && p.title === 'This organization could not be verified' && p.detail.includes('support@ironcrypto.com');
    }));

// The invite goes out from the inviter's own mail (PRJ-013: the server never emails the
// secret). A raw # in the draft's address would make the secret that address's fragment
// and cut it from the email, so every check reads the link back out of the draft.
const joinLink = 'https://www.ironcrypto.com/join/' + 'ab'.repeat(16) + '#' + 'Az09_-'.repeat(7) + 'x';
const draftParams = (href) => new URLSearchParams(href.slice(href.indexOf('?') + 1));

await check('a Google sign-in sends the invite with a Gmail draft', async () => {
    const t = O.inviteReadyText('acme', 'bob+work@example.com', joinLink, 'google', 'alice@acme.com');
    const u = new URL(t.send.href);
    const p = u.searchParams;
    return u.origin === 'https://mail.google.com' && u.pathname === '/mail/' && u.hash === ''
        && p.get('view') === 'cm' && p.get('authuser') === 'alice@acme.com'
        && p.get('to') === 'bob+work@example.com' && p.get('su') === 'Join acme on IronCrypto'
        && p.get('body') === t.body && t.body.includes('\n' + joinLink + '\n')
        && t.send.label === 'Send with Gmail' && t.send.newTab === true;
});
await check('a Gmail draft without the signed-in email leaves the account to Gmail', async () =>
    !new URL(O.inviteReadyText('acme', 'bob@example.com', joinLink, 'google', null).send.href).searchParams.has('authuser'));

await check('any other sign-in sends the invite with a mailto: draft', async () =>
    ['apple', 'unknown', undefined].every((provider) => {
        const t = O.inviteReadyText('acme', 'bob+work@example.com', joinLink, provider, 'alice@icloud.com');
        const h = t.send.href;
        const p = draftParams(h);
        return h.startsWith('mailto:bob%2Bwork@example.com?') && !h.includes('#')
            && p.get('subject') === 'Join acme on IronCrypto'
            && p.get('body') === t.body.replace(/\n/g, '\r\n') && p.get('body').includes('\r\n' + joinLink + '\r\n')
            && t.send.label === 'Send by email' && t.send.newTab === false;
    }));

await check('the invite email says who to sign in as and when it expires', async () => {
    const t = O.inviteReadyText('acme', 'bob@example.com', joinLink, 'google', 'alice@acme.com');
    return t.title === 'Invite link ready'
        && t.intro === 'Send this link to bob@example.com yourself, by email or in a message. It works once and expires in 7 days.'
        && t.body.includes('join acme on IronCrypto') && t.body.includes('Sign in with bob@example.com')
        && t.body.includes('expires in 7 days') && !/—|--/.test(t.body + t.intro + t.send.hint);
});

await check('invite rows by state', async () => {
    const who = { acc_id: 's1', username: 'bob' };
    const s = (inv, refused) => (O.inviteStatus(inv, { refused }) || { state: null }).state;
    return s({ admitted_seq: 3, acceptor: who }) === null
        && s({ admitted_seq: null, acceptor: null, expired: false }) === 'open'
        && s({ admitted_seq: null, acceptor: null, expired: true }) === 'expired'
        && s({ admitted_seq: null, acceptor: who, email_match: true }) === 'joining'
        && s({ admitted_seq: null, acceptor: who, email_match: false }) === 'approve'
        && s({ admitted_seq: null, acceptor: who, email_match: true }, true) === 'refused'
        && s({ admitted_seq: 0, acceptor: who }) === null;
});

// 2026-10-27 sandbox: someone who opened an invite signed out saw the plain home page, and
// after Join an empty Orgs screen. Each screen on the way now says where they are.
await check('a new vault is granted to members, not to deleted accounts still in the ledger', async () => {
    const s = await O.verifyLedger(V.org_id, V.ledger);  // alice and bob
    const live = O.grantees(s, [B]);
    const all = O.grantees(s);
    return live.length === 1 && live[0].accId === A && I.hex(live[0].encPub) === I.hex(alice.encPub) && all.length === 2;
});

await check('a deleted account in the member list says so', async () => {
    const t = O.goneMemberText('acme');
    return t.title === 'Deleted account' && t.pill === 'Account deleted'
        && t.removeTitle === 'Remove the deleted account?'
        && t.removeIntro === 'This member deleted their IronCrypto account and can no longer open anything in acme. ' +
            'Removing them takes them off the member list.';
});

await check('an invite from an account still in the member list waits for it to be removed', async () => {
    const row = { acceptor: { acc_id: B }, email_match: true, admitted_seq: null };
    const listed = O.inviteStatus(row, { stillListed: true });
    const mismatch = O.inviteStatus({ ...row, email_match: false }, { stillListed: true });
    return listed.state === 'listed' && mismatch.state === 'listed'
        && listed.text === 'Their deleted account is still in the member list. Remove it, and they join the next time ' +
            'you open IronCrypto.'
        && O.inviteStatus(row, {}).state === 'joining';
});

await check('a personal password becomes an org item with the same five fields', async () => {
    const record = { key: 'k1', title: 'Netflix', username: 'me@x.com', pwd: 'p', url: 'netflix.com', notes: '', last_accessed: 'x' };
    const f = O.fieldsFromPersonal(record);
    return JSON.stringify(f) === JSON.stringify({ title: 'Netflix', username: 'me@x.com', pwd: 'p', url: 'netflix.com', notes: '' })
        && JSON.stringify(O.fieldsFromPersonal({ key: 'k2', title: 'Wifi' }))
            === JSON.stringify({ title: 'Wifi', username: '', pwd: '', url: '', notes: '' });
});

await check('a password already in the vault is recognised', async () => {
    const record = { title: 'Netflix ', username: 'me@x.com', pwd: 'p', url: 'a.com' };
    return O.sameLogin(record, { title: 'Netflix', username: 'me@x.com', pwd: 'p', url: 'b.com' })
        && !O.sameLogin(record, { title: 'Netflix', username: 'me@x.com', pwd: 'q' })
        && !O.sameLogin(record, { title: 'Netflix', username: 'you@x.com', pwd: 'p' });
});

await check('adding passwords from your own vault says where they go and what happens', async () => {
    const none = O.addFromVaultText('Streaming', 'smith_family', 0);
    const one = O.addFromVaultText('Streaming', 'smith_family', 1);
    const many = O.addFromVaultText('Streaming', 'smith_family', 3);
    return none.title === 'Add passwords to Streaming' && none.confirm === 'Add passwords'
        && one.confirm === 'Add 1 password' && many.confirm === 'Add 3 passwords' && many.count === '3 selected'
        && none.intro === 'Pick passwords from your own vault. Every member of smith_family can see and change them.'
        && none.removeLabel === 'Remove them from my vault' && none.already === 'Already in Streaming'
        && none.selectAll === 'Select all' && none.clear === 'Clear' && none.added === 'Added'
        && !('removeHint' in none) && !Object.values(none).some((v) => v.includes('Android'))
        && O.addedText(1, 'Streaming', false) === 'Added 1 password to Streaming.'
        && O.addedText(3, 'Streaming', true) === 'Added 3 passwords to Streaming and removed them from your vault.'
        && O.addFailedText(2, 5, 'This vault is full') === '2 of 5 were added. The rest were not: This vault is full';
});

await check('join steps track the person', async () => {
    const st = (at) => O.joinSteps(at).map((s) => s.state).join(',');
    return st('signin') === 'current,todo,todo' && st('unlock') === 'done,current,todo' && st('join') === 'done,done,current'
        && O.joinSteps('signin').map((s) => s.label).join(' ') === 'Sign in Unlock Join';
});

await check('the invite card names who invited them and where signing in leads', async () => {
    const preview = { handle: 'acme', inviter: 'Alex Morgan', email: 'bob@example.com', accepted: false };
    const home = O.joinCardText(preview, 'signin', null);
    const loading = O.joinCardText(null, 'signin', null);
    const unlock = O.joinCardText(preview, 'unlock', 'Bob@Example.com');
    const other = O.joinCardText(preview, 'create', 'bob.personal@gmail.com');
    return home.title === 'Alex Morgan invited you to join acme'
        && home.detail === 'Sign in below with bob@example.com. New to IronCrypto? Signing in creates your free account.'
        && home.warning === null && home.steps[0].state === 'current'
        && loading.title === 'You have been invited to join an organization'
        && unlock.detail === 'Unlock with your master password. You join acme right after.'
        && unlock.warning === null && unlock.steps[1].state === 'current'
        && other.detail === 'Create your master password, then unlock with it. You join acme right after.'
        && other.warning.includes('went to bob@example.com') && other.warning.includes('signed in as bob.personal@gmail.com')
        && other.warning.includes('has to approve you');
});

await check('an inviter with no name is not called null', async () => {
    const t = O.joinCardText({ handle: 'acme', inviter: null, email: 'bob@example.com', accepted: false }, 'signin', null);
    return t.title === 'You have been invited to join acme';
});

await check('an invite that is gone or already accepted says so', async () => {
    const gone = O.joinCardText({ invalid: true }, 'signin', null);
    const accepted = O.joinCardText({ handle: 'acme', inviter: 'Alex', email: 'b@x.com', accepted: true }, 'unlock', 'b@x.com');
    return gone.title === 'This invite is no longer valid' && gone.steps === null
        && accepted.title === 'The invite to acme has been accepted' && accepted.steps === null;
});

await check('the join step on the Orgs screen', async () => {
    const t = O.joinOfferText({ handle: 'acme', email: 'Bob@Example.com' }, 'Alex Morgan (alexm)', 'bob@example.com');
    const other = O.joinOfferText({ handle: 'acme', email: 'bob@example.com' }, 'Alex', 'carol@example.com');
    return t.title === 'Alex Morgan (alexm) invited you to join acme' && t.confirm === 'Join acme' && t.warning === null
        && t.steps.map((s) => s.state).join(',') === 'done,done,current' && other.warning.includes('has to approve you');
});

await check('a join waiting for an admin says what it waits for', async () => {
    const w = O.pendingJoinText({ handle: 'acme', inviter: 'Alex Morgan', email_match: true });
    const a = O.pendingJoinText({ handle: 'acme', inviter: 'Alex Morgan', email_match: false });
    return w.pill === 'Waiting' && w.meta === 'Waiting for Alex Morgan to add you'
        && w.detail === 'This happens on its own the next time Alex Morgan or another admin of acme opens IronCrypto. acme then appears here.'
        && a.pill === 'Needs approval' && a.meta === 'Waiting for an admin to approve you'
        && O.joinedText(['acme']) === 'You are now a member of acme.'
        && O.joinedText(['a', 'b', 'c']) === 'You are now a member of a, b and c.'
        && O.joinProblemText('gone').title === 'This invite is no longer valid'
        && O.joinProblemText('network').title === 'Could not open the invite';
});

await check('missing grants follow org_v1.json (IC-050)', async () => {
    const wrong = V.missing_grants.cases.filter((c) => {
        const state = { members: Object.fromEntries(c.members.map((m) => [m, {}])) };
        const got = O.missingGrants(state, c.vaults, c.gone, c.limits).map((m) => [m.vaultId, m.kv, m.accId]);
        return JSON.stringify(got) !== JSON.stringify(c.expect);
    });
    return wrong.length === 0 || wrong.map((c) => c.name).join('; ');
});

await check('removing or leaving follows the regrant rule (IC-060)', async () => {
    const members = { s1: { role: 'owner' }, s2: { role: 'admin' }, s3: { role: 'member' } };
    const state = { members };
    const vaults = [{ vault_id: 'b1'.repeat(16), kv: 1, granted: ['s1', 's2', 's3'] }];
    const keys = { ['b1'.repeat(16)]: new Uint8Array(32) };
    const steps = (own, target, k) => O.removeSteps(state, own, target, vaults, [], k || keys);
    const pairs = (r) => (r.regrants || []).map((g) => g.accId).join(',');
    return steps('s1', 's1').blocked === 'leave' && steps('s2', 's2').blocked === 'leave'
        && !steps('s3', 's3').blocked && pairs(steps('s3', 's3')) === ''
        && !steps('s1', 's3').blocked && pairs(steps('s1', 's3')) === ''
        && !steps('s1', 's2').blocked && pairs(steps('s1', 's2')) === 's1,s3'
        && steps('s1', 's2', {}).blocked === 'regrant'
        && !steps('s1', 's3', {}).blocked;
});

await check('a secure link to an org login carries its fields, pwd as password (IC-073)', async () => {
    const item = { type: 'login', title: 'Wifi', username: 'ann', pwd: 'x1', url: 'example.com', notes: 'n', extra: { a: 1 } };
    const full = JSON.stringify(O.linkFieldsFromItem(item));
    const bare = JSON.stringify(O.linkFieldsFromItem({ title: 'Bare', pwd: '', url: null }));
    return full === JSON.stringify({ title: 'Wifi', url: 'example.com', username: 'ann', password: 'x1', notes: 'n' })
        && bare === JSON.stringify({ title: 'Bare' })
        && JSON.stringify(O.linkFieldsFromItem(V.item.fields)).includes('"password"') === !!V.item.fields.pwd
        && O.canSendLink(item) && O.canSendLink({ title: 'No type', pwd: 'x' }) && O.canSendLink({ type: null, pwd: 'x' })
        && !O.canSendLink(V.item_types.unknown_item.fields);
});

await check('regrants follow org_v1.json (IC-060)', async () => {
    const wrong = V.regrants.cases.filter((c) => {
        const state = { members: Object.fromEntries(c.members.map(([accId, role]) => [accId, { role }])) };
        const got = O.regrants(state, c.target, c.vaults, c.gone, c.demote).map((m) => [m.vaultId, m.kv, m.accId]);
        return JSON.stringify(got) !== JSON.stringify(c.expect);
    });
    return wrong.length === 0 || wrong.map((c) => c.name).join('; ');
});

// --- What the apps make ---
// tests/vectors/org_ios_v1.json and org_android_v1.json are written by the iOS and Android tests
// (see tests/test_org_ios_flow.py, which sends the same requests to the server): what each app
// sent, and what the server then served to the member that app admitted.

// The apps write object keys in no fixed order.
const canon = (v) => (Array.isArray(v) ? v.map(canon) : v && typeof v === 'object'
    ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])])) : v);

for (const [app, file] of [['iOS', 'org_ios_v1.json'], ['Android', 'org_android_v1.json']]) {
    const F = JSON.parse(fs.readFileSync(path.join(here, '../../vectors/', file)));
    const bobId = vecIdentity(F.bob);
    const served = F.served_to_bob;

    // PRJ-028: the app made the org, its invites and the close of the second one too.
    const invites = F.steps.filter((st) => st.path === '/service2/org/invite/create').map((st) => st.body);

    await check(`an org ${app} created replays in the web client from its create entry`, async () => {
        const s = await O.verifyLedger(F.org_id, served.ledger.slice(0, 1));
        const owner = s.members[F.alice.acc_id];
        return s.handle === F.handle && Object.keys(s.members).length === 1 && !!owner && owner.role === 'owner';
    });

    await check(`an add entry ${app} made verifies in the web client`, async () => {
        const s = await O.verifyLedger(F.org_id, served.ledger);
        const m = s.members[F.bob.acc_id];
        return s.seq === served.ledger.length - 1 && s.handle === F.handle && !!m && m.role === 'member'
            && m.inviteId === served.org.my_invite.invite_id;
    });

    await check(`an invite ${app} made is signed as the web client signs one`, async () => {
        const s = await O.verifyLedger(F.org_id, served.ledger);
        const wrong = [];
        for (const inv of invites) {
            const message = O.inviteMessage(I.fromHex(F.org_id), I.fromHex(inv.invite_id), F.alice.acc_id,
                I.fromB64(inv.secret_hash), inv.email, inv.expires_at, inv.sealed_to);
            const ok = await I.verifyRaw(s.members[F.alice.acc_id].sigPub, message, I.fromB64(inv.invite_sig));
            if (!ok || inv.sealed_to.join() !== Object.keys(inv.e_secrets).sort().join()) wrong.push(inv.invite_id);
        }
        return invites.length === 2 && (wrong.length === 0 || wrong.join());
    });

    await check(`a close entry ${app} made ends that invite in the web client`, async () => {
        const s = await O.verifyLedger(F.org_id, served.ledger);
        return served.ledger[2].type === 'close' && s.usedInvites.has(invites[1].invite_id) && s.usedInvites.size === 2;
    });

    await check(`a join ${app} accepted and admitted passes the web member's own check`, async () => {
        const s = await O.verifyLedger(F.org_id, served.ledger);
        return await O.checkOwnJoin(s, F.bob.acc_id, bobId, served.org.my_invite, false, I.fromHex(F.bob.dek),
            async (seq) => served.ledger.filter((r) => r.seq >= seq)) === 'admitted';
    });

    await check(`a grant ${app} made opens in the web client`, async () => {
        const s = await O.verifyLedger(F.org_id, served.ledger);
        const vk = await O.openGrant(s, served.org.grants.find((g) => g.vault_id === F.expect.vault_id), F.bob.acc_id, bobId);
        const vault = served.org.vaults.find((v) => v.vault_id === F.expect.vault_id);
        return I.hex(vk) === F.expect.vk && await O.vaultName(F.org_id, vault, vk) === F.expect.vault_name;
    });

    await check(`an item ${app} added and edited opens in the web client with every field`, async () => {
        const opened = await O.openItem(served.items[0], I.fromHex(F.expect.vk));
        return served.items.length === 1 && served.items[0].version === 2
            && JSON.stringify(canon(opened.fields)) === JSON.stringify(canon(F.expect.item_fields));
    });
}

async function emitFlow() {
    const dek = new Uint8Array(32);
    const created = await O.createOrg('webteam', A, alice, I.fromHex('ab'.repeat(16)));
    let s = await O.verifyLedger(created.org_id, [{ entry: created.entry, sig: created.sig }]);
    const inv = await O.createInvite(s, 'bob@example.com', 'https://www.ironcrypto.com', A, alice);
    const link = O.parseJoinLink(inv.url);
    const accepted = await O.acceptInvite(link, s.orgId, B, bob, dek);
    const row = { invite_id: inv.upload.invite_id, e_secret: inv.upload.e_secrets[A], proof_member: accepted.proof_member,
                  acceptor: vecPerson(V.bob), inviter: A, invite_sig: inv.upload.invite_sig, ...signedFields(inv.upload) };
    const admitted = await O.admit(s, row, A, alice);
    s = await O.verifyLedger(s.orgId, [{ entry: admitted.upload.entry, sig: admitted.upload.sig }], s, 1);
    const vault = await O.createVault(s, 'Shared', [{ accId: A, encPub: alice.encPub }, { accId: B, encPub: bob.encPub }], A, alice);
    const item = await O.sealItem(s.orgId, vault.upload.vault_id, 1, vault.vk, { title: 'Wifi', pwd: 'x' });
    // IC-070: a second invite, cancelled with a close entry.
    const cancelled = await O.createInvite(s, ' carol@example.com ', 'https://www.ironcrypto.com', A, alice);
    const close = await O.closeEntry(s, cancelled.upload.invite_id, A, alice);
    s = await O.verifyLedger(s.orgId, [{ entry: close.entry, sig: close.sig }], s, 2);
    const remove = await O.removeEntry(s, B, A, alice);
    console.log(JSON.stringify({
        alice: V.alice, bob: V.bob,
        steps: [
            { who: 'alice', path: '/service2/org/create', body: created },
            { who: 'alice', path: '/service2/org/invite/create', body: inv.upload },
            { who: 'bob', path: '/service2/org/invite/accept', body: accepted },
            { who: 'alice', path: '/service2/org/ledger', body: admitted.upload },
            { who: 'alice', path: '/service2/org/vault/create', body: vault.upload },
            { who: 'bob', path: '/service2/org/item/put', body: item.upload },
            { who: 'alice', path: '/service2/org/invite/create', body: cancelled.upload },
            { who: 'alice', path: '/service2/org/ledger', body: { org_id: close.org_id, entry: close.entry, sig: close.sig } },
            { who: 'alice', path: '/service2/org/ledger', body: { org_id: remove.org_id, entry: remove.entry, sig: remove.sig } },
        ],
    }));
}

if (failed) {
    console.log(`${failed} failed`);
    process.exit(1);
}
