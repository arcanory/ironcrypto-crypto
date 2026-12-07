"""Verifies the Python cryptographic reference specs against the checked-in vectors."""

import base64
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = ROOT / "spec"
VECTORS = ROOT / "vectors"
sys.path.insert(0, str(SPEC))

import connect_reference as connect_ref  # noqa: E402
import identity_keys  # noqa: E402
import identity_reference as id_ref  # noqa: E402
import orgs  # noqa: E402
import share_reference as share_ref  # noqa: E402
import signed_shares  # noqa: E402
import totp_reference as totp_ref  # noqa: E402


def _load(name):
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def test_pbkdf2_kdf_vectors_match_js():
    salt = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pwd = b"correct horse battery staple"
    k1 = hashlib.pbkdf2_hmac("sha256", pwd, salt, 10_000, dklen=32)
    k2 = hashlib.pbkdf2_hmac("sha256", pwd, salt, 600_000, dklen=32)
    assert k1.hex() == "d9f95f65c2df9d285d26882300ca5be29e3ed500556663835c4c62e270515022"
    assert k2.hex() == "ef177144eec9420cbc1093d2a8b344a92bc506d0d4ec9c028dd19f8324d8c1e6"


def test_identity_vectors():
    v = _load("identity_v1.json")
    ident = v["identity"]
    pub_bytes = bytes.fromhex(ident["identity_pub"])
    sig_bytes = bytes.fromhex(ident["identity_sig"])
    enc_pub = bytes.fromhex(ident["enc_pub"])
    sig_pub = bytes.fromhex(ident["sig_pub"])
    e_ident = base64.b64encode(bytes.fromhex(v["e_identity"]["combined"])).decode()

    identity_keys.validate(
        ident["identity_id"],
        base64.b64encode(pub_bytes).decode(),
        base64.b64encode(sig_bytes).decode(),
        e_ident,
    )
    fp = id_ref.fingerprint(enc_pub, sig_pub)
    assert fp.hex() == ident["fingerprint_sha256"]
    assert id_ref.fingerprint_display(fp) == ident["fingerprint_display"]
    id_ref.verify_raw(sig_pub, pub_bytes, sig_bytes)

    seal_v = v["seal"]
    opened = id_ref.open_seal(
        int(ident["enc_private_scalar"], 16),
        bytes.fromhex(seal_v["sealed"]),
        bytes.fromhex(seal_v["context"]),
    )
    assert opened == bytes.fromhex(seal_v["plaintext"])


def test_connect_vectors():
    v = _load("connect_v1.json")
    link_id = bytes.fromhex(v["link_id"])
    secret = bytes.fromhex(v["secret"])
    k = connect_ref.mac_key(link_id, secret)
    assert k.hex() == v["mac_key"]

    def _party(side):
        _, _, embedded_id, enc_pub, sig_pub = identity_keys.dec(base64.b64decode(side["identity_pub_b64"]))
        return connect_ref.party(embedded_id, enc_pub, sig_pub, side["pub_key"])

    creator = _party(v["creator"])
    acceptor = _party(v["acceptor"])
    pa = connect_ref.proof_a(k, link_id, creator)
    pb = connect_ref.proof_b(k, link_id, bytes.fromhex(v["creator"]["identity_id"]), acceptor)
    assert base64.b64encode(pa).decode() == v["proof_a_b64"]
    assert base64.b64encode(pb).decode() == v["proof_b_b64"]


def test_signed_share_vectors():
    v = _load("share_v2.json")
    sender_id = bytes.fromhex(v["sender"]["identity_id"])
    sender_sig_pub = bytes.fromhex(v["sender"]["sig_pub"])
    recipient_id = bytes.fromhex(v["recipient"]["identity_id"])
    recipient_enc_d = int(v["recipient"]["enc_private_scalar"], 16)
    sent_at = v["sent_at"]

    for name in ("password", "document", "item"):
        case = v[name]
        if name == "password":
            f = case["fields"]
            ih = signed_shares.password_item_hash(
                f["e_title"], f["e_url"], f["e_username"], f["e_pwd"], f["e_notes"],
            )
        elif name == "document":
            f = case["fields"]
            ih = signed_shares.document_item_hash(
                f["name"], f["original_filename"], f["file_type"], bytes.fromhex(case["file_sha256"]),
            )
        else:
            ih = signed_shares.item_share_hash(case["e_data"])
        assert ih.hex() == case["item_hash"]
        share_key = share_ref.open_share(
            name,
            (sender_id, sender_sig_pub),
            (recipient_id, recipient_enc_d),
            bytes.fromhex(case["share_id"]),
            sent_at,
            ih,
            base64.b64decode(case["e_share_key_b64"]),
            base64.b64decode(case["share_sig_b64"]),
        )
        assert share_key == bytes.fromhex(case["share_key"])


def test_org_vectors():
    v = _load("org_v1.json")
    org_id = bytes.fromhex(v["org_id"])
    prev = bytes(32)
    for row in v["ledger"]:
        parsed = orgs.parse_entry(row["entry"], row["sig"])
        assert parsed.org_id == org_id
        assert parsed.seq == row["seq"]
        assert parsed.prev_hash == prev
        assert parsed.hash.hex() == row["hash"]
        prev = bytes.fromhex(row["hash"])


def test_totp_vectors():
    v = _load("totp_v1.json")
    for case in v["codes"]:
        got = totp_ref.code(
            totp_ref.base32_decode(case["secret"]),
            case["time"],
            digits=case["digits"],
            period=case["period"],
            algorithm=case["algorithm"],
        )
        assert got == case["code"], case
    for case in v["base32"]:
        if "reason" in case:
            try:
                totp_ref.base32_decode(case["text"])
                raise AssertionError(f"expected Refused({case['reason']})")
            except totp_ref.Refused as err:
                assert err.reason == case["reason"]
        else:
            assert totp_ref.base32_decode(case["text"]).hex() == case["bytes_hex"]
