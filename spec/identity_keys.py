"""Identity keys: the per-account P-256 keys that verified sharing and orgs trust.

Spec: ic-notes wiki, org-crypto-design sections 2 and 3. The server never holds a
private key; it stores what clients upload and checks that the public half is
well formed and self-signed, so a buggy client cannot publish keys nobody can
use. Whether the keys belong to the right person is settled between clients
(fingerprints, invite and connect proofs), never here.

Byte layout, fixed once shipped (other people pin these keys):

    enc(f1, f2, ...)  = for each field: 4-byte big-endian length, then the bytes
    identity_pub      = enc("ic-identity-v1", suite, ident_id, enc_pub, sig_pub)
    identity_sig      = raw r || s (64 bytes), ECDSA P-256 SHA-256 by sig over identity_pub
    identity_id       = 16 random bytes, lowercase hex on the wire
    suite             = 0x01 for P-256; enc_pub and sig_pub are 65-byte uncompressed points
"""

import base64
import binascii
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

IDENTITY_LABEL = b'ic-identity-v1'
SUITE_P256 = b'\x01'
IDENT_ID_BYTES = 16
POINT_BYTES = 65
RAW_SIG_BYTES = 64

# e_identity is AES-GCM under the DEK: base64(12-byte IV || ciphertext || 16-byte tag).
# Its plaintext is enc(label, suite, two 32-byte scalars, two 65-byte points) plus
# length prefixes, so anything far outside this range is not an identity blob.
_E_IDENTITY_MAX_CHARS = 1024


class IdentityError(ValueError):
    pass


def enc(*fields):
    out = bytearray()
    for f in fields:
        if isinstance(f, str):
            f = f.encode('utf-8')
        out += struct.pack('>I', len(f)) + f
    return bytes(out)


def dec(data):
    fields, i = [], 0
    while i < len(data):
        if i + 4 > len(data):
            raise IdentityError('truncated length prefix')
        (n,) = struct.unpack('>I', data[i:i + 4])
        i += 4
        if i + n > len(data):
            raise IdentityError('truncated field')
        fields.append(data[i:i + n])
        i += n
    return fields


def _b64(value, name):
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, TypeError, ValueError):
        raise IdentityError(f'{name} is not base64')


def parse_identity_id(value):
    if not isinstance(value, str) or len(value) != IDENT_ID_BYTES * 2 or value != value.lower():
        raise IdentityError('identity_id must be 32 lowercase hex characters')
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise IdentityError('identity_id must be 32 lowercase hex characters')


def _point(raw, name):
    if len(raw) != POINT_BYTES or raw[0] != 0x04:
        raise IdentityError(f'{name} must be a 65-byte uncompressed P-256 point')
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError:
        raise IdentityError(f'{name} is not on P-256')


def verify_raw(sig_pub, message, raw_sig):
    """True if raw_sig (r || s, 64 bytes) is sig_pub's ECDSA P-256 SHA-256 signature over message."""
    if len(raw_sig) != RAW_SIG_BYTES:
        return False
    verifier = _point(sig_pub, 'sig_pub')
    r = int.from_bytes(raw_sig[:32], 'big')
    s = int.from_bytes(raw_sig[32:], 'big')
    try:
        verifier.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def public_keys(identity_pub):
    """(identity_id, enc_pub, sig_pub) from a stored identity_pub. Raises IdentityError."""
    fields = dec(_b64(identity_pub, 'identity_pub'))
    if len(fields) != 5 or fields[0] != IDENTITY_LABEL or fields[1] != SUITE_P256:
        raise IdentityError('identity_pub is not an ic-identity-v1 record')
    return fields[2], fields[3], fields[4]


def validate(identity_id, identity_pub, identity_sig, e_identity):
    """Check an upload. Returns None, or raises IdentityError saying what is wrong."""
    ident_id = parse_identity_id(identity_id)

    pub_bytes = _b64(identity_pub, 'identity_pub')
    fields = dec(pub_bytes)
    if len(fields) != 5 or fields[0] != IDENTITY_LABEL:
        raise IdentityError('identity_pub is not an ic-identity-v1 record')
    _, suite, embedded_id, enc_pub, sig_pub = fields
    if suite != SUITE_P256:
        raise IdentityError('unsupported identity key suite')
    if embedded_id != ident_id:
        raise IdentityError('identity_pub names a different identity_id')
    _point(enc_pub, 'enc_pub')
    _point(sig_pub, 'sig_pub')

    raw_sig = _b64(identity_sig, 'identity_sig')
    if len(raw_sig) != RAW_SIG_BYTES:
        raise IdentityError('identity_sig must be 64 bytes (raw r || s)')
    if not verify_raw(sig_pub, pub_bytes, raw_sig):
        raise IdentityError('identity_sig does not verify')

    if not isinstance(e_identity, str) or len(e_identity) > _E_IDENTITY_MAX_CHARS:
        raise IdentityError('e_identity missing or too long')
    if len(_b64(e_identity, 'e_identity')) < 12 + 16 + 1:
        raise IdentityError('e_identity too short')
