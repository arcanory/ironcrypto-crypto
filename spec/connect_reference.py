"""Reference implementation of connect link proofs, for tests only.

Clients do this, never the server (it never sees the secret). This is the one
executable definition of the byte layouts in the verified-sharing-keys Phase 3
plan (ic-notes wiki), and what tests/vectors/connect_v1.json is generated from.

    id, secret   16 and 32 random bytes, base64url without padding in the link
    k            HKDF-SHA256(ikm = secret, salt = empty, info = enc("ic-connect-mac-v1", id))
    party        identity_id (16 bytes), enc_pub, sig_pub, SHA-256 of the RSA pub_key string
    proof_a      HMAC-SHA256(k, enc("ic-connect-a-v1", id, creator party))
    proof_b      HMAC-SHA256(k, enc("ic-connect-b-v1", id, creator identity_id, acceptor party))
    e_secret     base64(iv || AES-GCM(DEK, enc(secret, note), aad = enc("ic-connect-secret-v1", id)))
"""

import hashlib
import hmac

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from identity_keys import enc


def mac_key(link_id, secret):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b'',
                info=enc('ic-connect-mac-v1', link_id)).derive(secret)


def rsa_sha256(pub_key):
    return hashlib.sha256(pub_key.encode('utf-8')).digest()


def party(identity_id, enc_pub, sig_pub, pub_key):
    return (identity_id, enc_pub, sig_pub, rsa_sha256(pub_key))


def proof_a(k, link_id, creator):
    return hmac.new(k, enc('ic-connect-a-v1', link_id, *creator), hashlib.sha256).digest()


def proof_b(k, link_id, creator_identity_id, acceptor):
    return hmac.new(k, enc('ic-connect-b-v1', link_id, creator_identity_id, *acceptor), hashlib.sha256).digest()


def secret_aad(link_id):
    return enc('ic-connect-secret-v1', link_id)


def e_secret(dek, iv, link_id, secret, note):
    return iv + AESGCM(dek).encrypt(iv, enc(secret, note), secret_aad(link_id))
