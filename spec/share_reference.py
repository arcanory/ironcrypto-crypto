"""Reference implementation of the client side of signed shares, for tests only.

Clients seal and sign; the server only checks what it can. This is the one
executable definition of the byte layouts in app/signed_shares.py (and the
verified-sharing-keys Phase 4 plan in the ic-notes wiki), and what
tests/vectors/share_v2.json is generated from.
"""

import hashlib

import identity_reference as ref
import signed_shares as ss


def make(kind, sender, recipient, share_key, share_id, sent_at, item_hash, eph_d, iv):
    """Seal share_key to the recipient and sign. sender: (identity_id, sig private key);
    recipient: (identity_id, enc_pub). Returns (context, sealed, signature)."""
    sender_id, sender_sig_key = sender
    recipient_id, recipient_enc_pub = recipient
    ctx = ss.context(kind, share_id, sent_at, sender_id, recipient_id)
    sealed = ref.seal(recipient_enc_pub, share_key, ctx, eph_d, iv)
    sig = ref.sign_raw(sender_sig_key, ss.signed_message(ctx, sealed, item_hash))
    return ctx, sealed, sig


def open_share(kind, sender, recipient, share_id, sent_at, item_hash, sealed, sig):
    """What a recipient does: check the signature against the pinned sender, then
    open the seal. sender: (identity_id, sig_pub); recipient: (identity_id, enc private
    scalar). Returns the share key; raises on any mismatch."""
    sender_id, sender_sig_pub = sender
    recipient_id, recipient_enc_d = recipient
    ctx = ss.context(kind, share_id, sent_at, sender_id, recipient_id)
    ref.verify_raw(sender_sig_pub, ss.signed_message(ctx, sealed, item_hash), sig)
    return ref.open_seal(recipient_enc_d, sealed, ctx)


def file_sha256(data):
    return hashlib.sha256(data).digest()
