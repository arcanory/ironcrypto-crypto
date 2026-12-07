"""Reference implementation of the client side of organizations, for tests only.

One executable definition of the byte layouts in app/orgs.py (org-crypto-design
sections 4 to 6): ledger entries, grants and invite proofs. Web, iOS and Android will
reproduce vectors made from it once they implement orgs.
"""

import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import identity_reference as ref
import orgs
from identity_keys import enc


class Person(object):
    """An account's identity keys, made deterministically from a label."""

    def __init__(self, label):
        self.ident_id = hashlib.sha256(('id:' + label).encode()).digest()[:16]
        self.enc_d = ref.scalar_from_label('enc:' + label)
        self.sig_key = ref.private_key(ref.scalar_from_label('sig:' + label))
        self.enc_pub = ref.point(ref.private_key(self.enc_d))
        self.sig_pub = ref.point(self.sig_key)
        self.identity_pub = ref.identity_pub(self.ident_id, self.enc_pub, self.sig_pub)

    def account_fields(self):
        return dict(identity_id=self.ident_id.hex(),
                    identity_pub=base64.b64encode(self.identity_pub).decode(),
                    identity_sig=base64.b64encode(ref.sign_raw(self.sig_key, self.identity_pub)).decode())

    def sign(self, message):
        return ref.sign_raw(self.sig_key, message)


def b64(raw):
    return base64.b64encode(raw).decode()


def entry(org_id, seq, prev_hash, type_, body_fields, signer_acc_id, signer):
    """(entry_b64, sig_b64, hash bytes) for one signed ledger entry."""
    raw = orgs.entry_bytes(bytes.fromhex(org_id), seq, prev_hash, type_, enc(*body_fields), signer_acc_id)
    sig = signer.sign(raw)
    return b64(raw), b64(sig), orgs.entry_hash(raw, sig)


def create_body(handle, acc_id, person):
    return [handle, acc_id, person.identity_pub]


def add_body(acc_id, person, role, invite_id):
    return [acc_id, person.identity_pub, role, bytes.fromhex(invite_id)]


def grant(org_id, vault_id, kv, member_acc_id, member, granter, vault_key=None):
    """One grant upload: the vault key sealed to the member and signed by the granter."""
    vault_key = vault_key or os.urandom(32)
    ctx = orgs.grant_context(bytes.fromhex(org_id), bytes.fromhex(vault_id), kv, member_acc_id)
    sealed = ref.seal(member.enc_pub, vault_key, ctx, ref.scalar_from_label('eph:' + member_acc_id), os.urandom(12))
    return {'acc_id': member_acc_id, 'e_vault_key': b64(sealed),
            'grant_sig': b64(granter.sign(orgs.grant_message(ctx, sealed)))}


def invite_key(secret, org_id, invite_id):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=enc('ic-invite-mac-v1', bytes.fromhex(org_id), bytes.fromhex(invite_id))).derive(secret)


def proof_member(secret, org_id, invite_id, acc_id, person):
    msg = enc('ic-join-member-v1', bytes.fromhex(org_id), bytes.fromhex(invite_id), acc_id, person.identity_pub)
    return b64(hmac.new(invite_key(secret, org_id, invite_id), msg, hashlib.sha256).digest())


def proof_admin(secret, org_id, invite_id, admin, head_hash):
    msg = enc('ic-join-admin-v1', bytes.fromhex(org_id), bytes.fromhex(invite_id), admin.sig_pub, head_hash)
    return b64(hmac.new(invite_key(secret, org_id, invite_id), msg, hashlib.sha256).digest())


def invite_message(org_id, invite_id, inviter_acc_id, secret, email, expires_at, sealed_to):
    return orgs.invite_message(bytes.fromhex(org_id), bytes.fromhex(invite_id), inviter_acc_id,
                               hashlib.sha256(secret).digest(), email, expires_at, sealed_to)


def invite_sig(secret, org_id, invite_id, inviter_acc_id, inviter, email, expires_at, sealed_to):
    """The inviting admin's signature over the invite (IC-058, IC-069, IC-070), base64."""
    return b64(inviter.sign(invite_message(org_id, invite_id, inviter_acc_id, secret, email, expires_at, sealed_to)))


def close_body(invite_id):
    """IC-070: an admin ends an invite (Cancel, Decline, Remove)."""
    return [bytes.fromhex(invite_id)]


def secret_hash(secret):
    return b64(hashlib.sha256(secret).digest())


def secret_context(org_id, invite_id, admin_acc_id):
    return enc('ic-invite-secret-v1', bytes.fromhex(org_id), bytes.fromhex(invite_id), admin_acc_id)


def member_secret_aad(invite_id):
    return enc('ic-invite-member-secret-v1', bytes.fromhex(invite_id))


def name_aad(org_id, vault_id):
    return enc('ic-vault-name-v1', bytes.fromhex(org_id), bytes.fromhex(vault_id))


def item_aad(vault_id, item_uid):
    return enc('ic-item-v1', bytes.fromhex(vault_id), bytes.fromhex(item_uid))


def item_key_aad(vault_id, kv, item_uid):
    import struct
    return enc('ic-itemkey-v1', bytes.fromhex(vault_id), struct.pack('>Q', kv), bytes.fromhex(item_uid))


def gcm(key, plaintext, aad, iv):
    """base64(IV || ciphertext || tag)."""
    return b64(ref.aes_gcm_combined(key, iv, plaintext, aad))


# Item contents (org-crypto-design section 6) are an open JSON object. `type` is
# optional and absent means a login. A client keeps fields it does not know when it
# edits, and shows a type it does not know read-only, never editing it.
KNOWN_ITEM_TYPES = ('login',)


def item_kind(fields):
    """The item's type if a client can edit it, else 'unknown'. null counts as absent,
    since the apps' JSON decoders do not tell the two apart."""
    type_ = fields.get('type')
    if type_ is None:
        return 'login'
    return type_ if type_ in KNOWN_ITEM_TYPES else 'unknown'


def edited_fields(opened, form):
    """An edit: the form's values over the object it opened, never the form alone."""
    return {**opened, **form}


VAULT_ACCESS_ALL = 'all'


def missing_grants(members, vaults, gone, limits):
    """IC-050: what an admin's client grants on its own. members are the account ids the
    verified ledger lists; vaults are GET /service2/org/<id> rows, whose granted list (admins
    only) names who holds a grant at the vault's current kv. Only on a plan where every member
    holds every vault, and never to a deleted account. Returns (vault_id, kv, acc_id) in
    vault order, then member order."""
    if (limits or {}).get('vault_access') != VAULT_ACCESS_ALL:
        return []
    out = set(gone or [])
    return [(v['vault_id'], v['kv'], acc_id) for v in vaults if isinstance(v.get('granted'), list)
            for acc_id in members if acc_id not in v['granted'] and acc_id not in out]


def regrants(members, target, vaults, gone, demote=False):
    """IC-060: the grants a remaining admin's client signs before an admin stops being one.
    A grant opens only while its signer is an admin in the verified ledger, so once an admin is
    removed (a deleted account too) or demoted, every grant they signed stops opening, for
    everyone. The owner's rule (2026-11-02, no format change): re-sign first, then post the
    remove or role entry.

    members: [acc_id, role] pairs in ledger order. target: the admin who is leaving the admin
    roles. vaults: GET /service2/org/<id> rows; granted (admins only) names who holds a grant at
    the vault's current kv. gone: deleted accounts, which the server refuses grants to. demote:
    the target stays a member (a role entry), so they are re-granted too; on a remove they are
    not. Returns [] when target is not an admin; otherwise (vault_id, kv, acc_id) for every
    current holder the ledger lists, in vault order then member order. Every holder is re-signed,
    not only those the target signed for: the client cannot see who signed a grant to someone
    else, and a fresh grant of the same key replaces the old one."""
    roles = dict(members)
    if roles.get(target) not in orgs.ADMIN_ROLES:
        return []
    out = set(gone or [])
    return [(v['vault_id'], v['kv'], acc_id) for v in vaults if isinstance(v.get('granted'), list)
            for acc_id, _ in members
            if acc_id in v['granted'] and acc_id not in out and (demote or acc_id != target)]
