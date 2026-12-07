"""Signed shares: person-to-person shares, version 2 (verified sharing, Phase 4).

Spec: ic-notes wiki, verified-sharing-keys Phase 4. The sender's client seals
the share key to the recipient's identity enc key and signs the share with its
identity sig key; the recipient's client checks the signature against its pin
for the sender before showing anything. Version 1 is the RSA share.

Byte layout, fixed once shipped (enc() as in identity_keys):

    share_id     16 random bytes from the sender's client, lowercase hex on the wire
    sent_at      the sender's clock, Unix seconds, 8 bytes big-endian inside enc()
    context      enc("ic-share-v1", kind, share_id, sent_at, sender identity_id, recipient identity_id)
    e_share_key  base64(seal(recipient enc_pub, share key, context)), 126 bytes
    item_hash    password: SHA-256(enc("ic-share-item-v1", e_title, e_url, e_username, e_pwd, e_notes))
                 document: SHA-256(enc("ic-share-item-v1", name, original_filename, file_type, file_sha256))
                 item (a card, an API key or a secure note, PRJ-030): SHA-256(enc("ic-share-item-v1", e_data))
    file_sha256  documents only: SHA-256 of the encrypted file as uploaded, also on the row as hex,
                 so a recipient can check the signature before downloading and the file after
    share_sig    raw r || s by the sender's sig key over
                 enc("ic-share-sig-v1", context, SHA-256(sealed key), item_hash)

The server checks what it can (both identities exist and are the ones named,
sizes, the signature against the sender's stored keys) to catch buggy clients.
It cannot open the seal, and the recipient never relies on these checks.
"""

import base64
import binascii
import hashlib
import re
import struct

import identity_keys
from identity_keys import enc

SHARE_V1 = 1
SHARE_V2 = 2
KIND_PASSWORD = 'password'
KIND_DOCUMENT = 'document'
KIND_ITEM = 'item'

# 0x01 || ephemeral point (65) || IV (12) || sealed 32-byte key (32) || tag (16)
SEALED_BYTES = 1 + 65 + 12 + 32 + 16
_SHARE_ID = re.compile(r'^[0-9a-f]{32}$')

# AppConfig key the owner flips to 2 once every client reads version 2. From then
# on clients send only version 2 and version 1 uploads are refused.
SEND_VERSION_SETTING = 'share_send_version'

# Fields a version 2 row adds; left out of a version 1 row's JSON.
V2_FIELDS = ('share_v', 'share_id', 'sent_at', 'e_share_key', 'share_sig',
             'from_identity_id', 'to_identity_id', 'file_sha256')


class ShareError(ValueError):
    pass


def context(kind, share_id, sent_at, sender_identity_id, recipient_identity_id):
    return enc('ic-share-v1', kind, share_id, struct.pack('>Q', sent_at),
               sender_identity_id, recipient_identity_id)


def _strings(*values):
    if not all(isinstance(v, str) for v in values):
        raise ShareError('every signed field must be a string (empty when unused)')
    return values


def password_item_hash(e_title, e_url, e_username, e_pwd, e_notes):
    return hashlib.sha256(enc('ic-share-item-v1', *_strings(e_title, e_url, e_username, e_pwd, e_notes))).digest()


def document_item_hash(name, original_filename, file_type, file_sha256):
    return hashlib.sha256(enc('ic-share-item-v1', *_strings(name, original_filename, file_type), file_sha256)).digest()


def item_share_hash(e_data):
    return hashlib.sha256(enc('ic-share-item-v1', *_strings(e_data))).digest()


def signed_message(ctx, sealed, item_hash):
    return enc('ic-share-sig-v1', ctx, hashlib.sha256(sealed).digest(), item_hash)


def _b64(value, name):
    try:
        return base64.b64decode(value or '', validate=True)
    except (binascii.Error, TypeError, ValueError):
        raise ShareError(f'{name} is not base64')


def _identity(acc, who):
    if not (acc.e_dek and acc.identity_id and acc.identity_pub):
        raise ShareError(f'{who} has no identity keys')
    try:
        ident_id, enc_pub, sig_pub = identity_keys.public_keys(acc.identity_pub)
    except identity_keys.IdentityError as exc:
        raise ShareError(f'{who} identity keys unreadable: {exc}')
    return ident_id, sig_pub


def check(kind, sender, recipient, fields, item_hash):
    """Check a version 2 upload. `fields` holds share_id, sent_at, e_share_key,
    share_sig, from_identity_id and to_identity_id as sent. Returns the values to
    store, or raises ShareError saying what is wrong."""
    share_id = fields.get('share_id')
    if not isinstance(share_id, str) or not _SHARE_ID.match(share_id):
        raise ShareError('share_id must be 32 lowercase hex characters')
    try:
        sent_at = int(fields.get('sent_at'))
    except (TypeError, ValueError):
        raise ShareError('sent_at must be Unix seconds')
    if not 0 < sent_at < 2 ** 63:
        raise ShareError('sent_at out of range')

    sender_ident, sender_sig_pub = _identity(sender, 'sender')
    recipient_ident, _ = _identity(recipient, 'recipient')
    if fields.get('from_identity_id') != sender.identity_id:
        raise ShareError('from_identity_id is not the sender\'s current identity')
    if fields.get('to_identity_id') != recipient.identity_id:
        raise ShareError('to_identity_id is not the recipient\'s current identity')

    sealed = _b64(fields.get('e_share_key'), 'e_share_key')
    if len(sealed) != SEALED_BYTES or sealed[0] != 0x01:
        raise ShareError(f'e_share_key must be a {SEALED_BYTES}-byte seal')
    sig = _b64(fields.get('share_sig'), 'share_sig')

    ctx = context(kind, bytes.fromhex(share_id), sent_at, sender_ident, recipient_ident)
    if not identity_keys.verify_raw(sender_sig_pub, signed_message(ctx, sealed, item_hash), sig):
        raise ShareError('share_sig does not verify against the sender\'s identity')

    return dict(share_v=SHARE_V2, share_id=share_id, sent_at=sent_at,
                e_share_key=fields['e_share_key'], share_sig=fields['share_sig'],
                from_identity_id=sender.identity_id, to_identity_id=recipient.identity_id)
