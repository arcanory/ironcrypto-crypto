"""Reference implementation of the client side of identity keys, for tests only.

The server never does any of this: clients do. It exists so the byte layouts in
ic-notes org-crypto-design sections 2 and 3 have one executable definition, and
so tests/vectors/identity_v1.json can be regenerated and checked. Web, iOS and
Android each reproduce that file in their own test suites.
"""

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from identity_keys import IDENTITY_LABEL, SUITE_P256, enc

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def scalar_from_label(label):
    """A fixed, valid P-256 private scalar for test vectors."""
    return int.from_bytes(hashlib.sha256(label.encode()).digest(), 'big') % (P256_N - 1) + 1


def private_key(d):
    return ec.derive_private_key(d, ec.SECP256R1())


def point(key):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def identity_pub(ident_id, enc_pub, sig_pub):
    return enc(IDENTITY_LABEL, SUITE_P256, ident_id, enc_pub, sig_pub)


def fingerprint(enc_pub, sig_pub):
    return hashlib.sha256(enc('ic-fp-v1', SUITE_P256, sig_pub, enc_pub)).digest()


def fingerprint_display(fp):
    h = fp[:16].hex()
    return ' '.join(h[i:i + 4] for i in range(0, 32, 4))


def raw_to_der(raw):
    return encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))


def der_to_raw(der):
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')


def sign_raw(key, message):
    return der_to_raw(key.sign(message, ec.ECDSA(hashes.SHA256())))


def verify_raw(pub_point, message, raw):
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_point)
    pub.verify(raw_to_der(raw), message, ec.ECDSA(hashes.SHA256()))


def identity_private_plaintext(enc_d, enc_pub, sig_d, sig_pub):
    """Plaintext of e_identity. The public points ride along so a client can
    rebuild its keys (Web Crypto's JWK import wants x and y) without trusting the
    server's copy of identity_pub, and can detect if that copy was changed."""
    return enc('ic-identity-key-v1', SUITE_P256,
               enc_d.to_bytes(32, 'big'), enc_pub, sig_d.to_bytes(32, 'big'), sig_pub)


def identity_private_aad(ident_id):
    return enc('ic-identity-priv-v1', ident_id)


def aes_gcm_combined(key, iv, plaintext, aad):
    """base64 payload format used for every DEK ciphertext: IV || ciphertext || tag."""
    return iv + AESGCM(key).encrypt(iv, plaintext, aad)


def seal_key(eph_pub, recipient_pub, shared, context):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + recipient_pub,
                info=enc('ic-seal-v1', context)).derive(shared)


def seal(recipient_pub, plaintext, context, eph_d, iv):
    eph = private_key(eph_d)
    eph_pub = point(eph)
    recipient = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), recipient_pub)
    shared = eph.exchange(ec.ECDH(), recipient)
    key = seal_key(eph_pub, recipient_pub, shared, context)
    return b'\x01' + eph_pub + iv + AESGCM(key).encrypt(iv, plaintext, context)


def open_seal(recipient_d, sealed, context):
    if sealed[0] != 0x01:
        raise ValueError('unknown seal version')
    eph_pub, iv, body = sealed[1:66], sealed[66:78], sealed[78:]
    me = private_key(recipient_d)
    eph = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), eph_pub)
    shared = me.exchange(ec.ECDH(), eph)
    key = seal_key(eph_pub, point(me), shared, context)
    return AESGCM(key).decrypt(iv, body, context)

