"""Organizations: the byte layouts the org membership ledger and vault grants are signed over.

Spec: ic-notes wiki, org-crypto-design sections 4 to 6, and PRJ-013 Phase 1. The
clients are the authority: each one checks the whole ledger and every grant
signature before trusting a member's keys or a vault key. This module lets the
server run the same checks on upload, so a buggy client cannot write a ledger or a
grant that every other client would refuse. It never sees a vault key or an
invite secret.

Byte layout, fixed once shipped (enc() as in identity_keys; ids are raw bytes,
lowercase hex on the wire; acc_id is the account key id as a UTF-8 string):

    entry      enc("ic-orgledger-v1", org_id, seq, prev_hash, type, body, signer_acc_id)
               seq is 8 bytes big-endian; prev_hash is 32 zero bytes for seq 0
    sig        raw r || s by the signer's identity sig key over entry
    hash       SHA-256(entry || sig)
    bodies     create  enc(handle, acc_id, identity_pub)
               add     enc(acc_id, identity_pub, role, invite_id)
               role    enc(acc_id, role)
               remove  enc(acc_id)
               close   enc(invite_id): an admin ends an invite, so no client admits with it (IC-070)
               identity_pub is the decoded ic-identity-v1 record the member published

    grant context  enc("ic-grant-v1", org_id, vault_id, kv, member_acc_id), kv 8 bytes big-endian
    e_vault_key    base64(seal(member enc_pub, vault key, grant context)), 126 bytes
    grant_sig      raw r || s by the granting admin over
                   enc("ic-grant-sig-v1", grant context, SHA-256(sealed key))

    invite MAC key   HKDF-SHA256(secret, info = enc("ic-invite-mac-v1", org_id, invite_id))
    proof_member     HMAC(k, enc("ic-join-member-v1", org_id, invite_id, acc_id, identity_pub))
    proof_admin      HMAC(k, enc("ic-join-admin-v1", org_id, invite_id, admin sig_pub, ledger head hash))
                     The server stores and relays both; it cannot check them.
    invite_sig       raw r || s by the inviter over enc("ic-invite-v2", org_id, invite_id, inviter_acc_id,
                     SHA-256(secret), email, expires_at, enc(sealed_to...)); expires_at is unix seconds,
                     8 bytes big-endian; sealed_to the acc ids the secret is sealed to, in the order signed
"""

import base64
import binascii
import hashlib
import re
import struct

import identity_keys
from identity_keys import enc, dec

LEDGER_LABEL = b'ic-orgledger-v1'
TYPE_CREATE = 'create'
TYPE_ADD = 'add'
TYPE_ROLE = 'role'
TYPE_REMOVE = 'remove'
TYPE_CLOSE = 'close'
# rekey and recovery are in the design (sections 4 and Phase 4) but not accepted yet.
TYPES = (TYPE_CREATE, TYPE_ADD, TYPE_ROLE, TYPE_REMOVE, TYPE_CLOSE)
_BODY_FIELDS = {TYPE_CREATE: 3, TYPE_ADD: 4, TYPE_ROLE: 2, TYPE_REMOVE: 1, TYPE_CLOSE: 1}

ROLE_OWNER = 'owner'
ROLE_ADMIN = 'admin'
ROLE_MEMBER = 'member'
ROLES = (ROLE_OWNER, ROLE_ADMIN, ROLE_MEMBER)
ADMIN_ROLES = (ROLE_OWNER, ROLE_ADMIN)

ID_BYTES = 16
HASH_BYTES = 32
ZERO_HASH = b'\x00' * HASH_BYTES
SEALED_BYTES = 1 + 65 + 12 + 32 + 16
HMAC_BYTES = 32
_HEX_ID = re.compile(r'^[0-9a-f]{32}$')


class OrgError(ValueError):
    pass


def valid_id(value):
    return isinstance(value, str) and bool(_HEX_ID.match(value))


def b64(value, name, size=None):
    try:
        raw = base64.b64decode(value or '', validate=True)
    except (binascii.Error, TypeError, ValueError):
        raise OrgError(f'{name} is not base64')
    if size is not None and len(raw) != size:
        raise OrgError(f'{name} must be {size} bytes')
    return raw


def entry_bytes(org_id, seq, prev_hash, type_, body, signer_acc_id):
    return enc(LEDGER_LABEL, org_id, struct.pack('>Q', seq), prev_hash, type_, body, signer_acc_id)


def entry_hash(entry, sig):
    return hashlib.sha256(entry + sig).digest()


class Entry(object):
    """A parsed ledger entry. body holds the decoded body fields (bytes)."""

    def __init__(self, raw, sig, org_id, seq, prev_hash, type_, body, signer_acc_id):
        self.raw, self.sig = raw, sig
        self.org_id, self.seq, self.prev_hash = org_id, seq, prev_hash
        self.type, self.body, self.signer_acc_id = type_, body, signer_acc_id

    @property
    def hash(self):
        return entry_hash(self.raw, self.sig)

    def text(self, i):
        try:
            return self.body[i].decode('utf-8')
        except UnicodeDecodeError:
            raise OrgError('ledger entry body field is not UTF-8')


def parse_entry(entry_b64, sig_b64):
    """Decode an uploaded entry and signature. Raises OrgError; checks no signature yet."""
    raw = b64(entry_b64, 'entry')
    sig = b64(sig_b64, 'sig', identity_keys.RAW_SIG_BYTES)
    try:
        fields = dec(raw)
    except identity_keys.IdentityError as exc:
        raise OrgError(f'entry is not enc() encoded: {exc}')
    if len(fields) != 7 or fields[0] != LEDGER_LABEL:
        raise OrgError('entry is not an ic-orgledger-v1 record')
    _, org_id, seq, prev_hash, type_, body, signer = fields
    if len(org_id) != ID_BYTES:
        raise OrgError('entry org_id must be 16 bytes')
    if len(seq) != 8:
        raise OrgError('entry seq must be 8 bytes')
    if len(prev_hash) != HASH_BYTES:
        raise OrgError('entry prev_hash must be 32 bytes')
    try:
        type_ = type_.decode('ascii')
        signer = signer.decode('utf-8')
    except UnicodeDecodeError:
        raise OrgError('entry type or signer is not text')
    if type_ not in TYPES:
        raise OrgError(f'unsupported ledger entry type {type_!r}')
    try:
        body_fields = dec(body)
    except identity_keys.IdentityError as exc:
        raise OrgError(f'entry body is not enc() encoded: {exc}')
    if len(body_fields) != _BODY_FIELDS[type_]:
        raise OrgError(f'{type_} body must have {_BODY_FIELDS[type_]} fields')
    return Entry(raw, sig, org_id, struct.unpack('>Q', seq)[0], prev_hash, type_, body_fields, signer)


def identity_record(acc):
    """The decoded identity_pub an account published, and its sig key. Raises OrgError."""
    if not (acc and acc.e_dek and acc.identity_id and acc.identity_pub):
        raise OrgError('account has no identity keys')
    try:
        _, _, sig_pub = identity_keys.public_keys(acc.identity_pub)
        return base64.b64decode(acc.identity_pub), sig_pub
    except (identity_keys.IdentityError, binascii.Error) as exc:
        raise OrgError(f'identity keys unreadable: {exc}')


def check_signature(entry, signer_acc):
    _, sig_pub = identity_record(signer_acc)
    if not identity_keys.verify_raw(sig_pub, entry.raw, entry.sig):
        raise OrgError('ledger entry signature does not verify against the signer\'s identity')


def invite_message(org_id, invite_id, inviter_acc_id, secret_hash, email, expires_at, sealed_to):
    # IC-058: the inviting admin's signature binds the invite's secret (by hash) to them, so a
    # client admits only a secret an admin of its verified ledger vouched for. The secret reaches
    # each admin in an anonymous seal, which anyone holding that admin's public key could make.
    # IC-069: it also lists who the secret was sealed to, so a client refuses an invite once one of
    # them is no longer an admin. IC-070: the email and the expiry are the inviter's, not the server's.
    return enc('ic-invite-v2', org_id, invite_id, inviter_acc_id, secret_hash, email,
               struct.pack('>Q', expires_at), enc(*sealed_to))


def check_invite(org_id, invite_id, inviter_acc, secret_hash_b64, invite_sig_b64, email, expires_at, sealed_to):
    """Check an invite upload's signature against the inviter's identity. Raises OrgError."""
    secret_hash = b64(secret_hash_b64, 'secret_hash', HASH_BYTES)
    sig = b64(invite_sig_b64, 'invite_sig', identity_keys.RAW_SIG_BYTES)
    _, sig_pub = identity_record(inviter_acc)
    message = invite_message(bytes.fromhex(org_id), bytes.fromhex(invite_id), str(inviter_acc.key.id()), secret_hash,
                             email, expires_at, sealed_to)
    if not identity_keys.verify_raw(sig_pub, message, sig):
        raise OrgError('invite_sig does not verify against your identity')


def grant_context(org_id, vault_id, kv, member_acc_id):
    return enc('ic-grant-v1', org_id, vault_id, struct.pack('>Q', kv), member_acc_id)


def grant_message(context, sealed):
    return enc('ic-grant-sig-v1', context, hashlib.sha256(sealed).digest())


def check_grant(org_id, vault_id, kv, member_acc_id, e_vault_key, grant_sig, granter_acc):
    """Check one grant upload. Raises OrgError."""
    sealed = b64(e_vault_key, 'e_vault_key', SEALED_BYTES)
    if sealed[0] != 0x01:
        raise OrgError('e_vault_key is not a version 1 seal')
    sig = b64(grant_sig, 'grant_sig', identity_keys.RAW_SIG_BYTES)
    _, sig_pub = identity_record(granter_acc)
    ctx = grant_context(bytes.fromhex(org_id), bytes.fromhex(vault_id), kv, member_acc_id)
    if not identity_keys.verify_raw(sig_pub, grant_message(ctx, sealed), sig):
        raise OrgError('grant_sig does not verify against the granter\'s identity')
