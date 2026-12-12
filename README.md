# IronCrypto Cryptography & Test Vectors

This repository publishes IronCrypto's client-side cryptographic implementations (JavaScript / Web Crypto), executable Python protocol specifications, and the shared cross-platform test vectors verified across IronCrypto's web, iOS (Swift / CryptoKit), and Android (Kotlin / JCA) clients.

Full architecture and threat model: [https://www.ironcrypto.com/security](https://www.ironcrypto.com/security)

## What is in this repository

### Client JavaScript modules (`js/`)
Pure Web Crypto modules with no DOM dependencies (run directly in browsers and Node 20+):

| File | Purpose |
|------|---------|
| `js/aes-gcm.js` | AES-256-GCM encryption and decryption (`base64(12-byte IV \|\| ciphertext \|\| 16-byte tag)`). |
| `js/crypto-service.js` | Key hierarchy (Master Key, DEK) and hardcoded `enc_version` to PBKDF2 work-factor map (`v1`: 10,000 rounds, `v2`: 600,000 rounds). Fails closed on unknown versions. |
| `js/ic-identity.js` | Per-account P-256 identity keys (`ic-identity-v1`), ECDH + HKDF-SHA256 + AES-256-GCM sealing, ECDSA signatures, and human-readable security codes. |
| `js/ic-contacts.js` | DEK-encrypted pinned contact list with monotonic rollback protection. |
| `js/ic-connect.js` | Single-use out-of-band connect links using URL-fragment secrets and HMAC-SHA256 proofs. |
| `js/ic-shares.js` | Signed person-to-person shares (`share_v 2`) for passwords, documents, and vault items. |
| `js/ic-orgs.js` | Organization cryptography: signed hash-chained membership ledger (`ic-orgledger-v1`), signed vault grants (`ic-grant-v1`), and signed invite proofs (`ic-invite-v2`). |
| `js/ic-totp.js` | RFC 6238 verification codes (TOTP), base32 decoding, canonical `otpauth://` URIs, and Google Authenticator `otpauth-migration://` protobuf parsing. |

### Executable specifications (`spec/`)
Pure Python specifications defining canonical byte layouts (`enc(f1, f2, ...)` with 4-byte big-endian length prefixes) and reference implementations used to generate and verify the shared vectors:

- `spec/identity_keys.py`, `spec/identity_reference.py`
- `spec/connect_reference.py`
- `spec/signed_shares.py`, `spec/share_reference.py`
- `spec/orgs.py`, `spec/org_reference.py`
- `spec/totp_reference.py`

### Cross-platform test vectors (`vectors/`)
Fixed byte-for-byte test cases satisfied identically by IronCrypto Web, iOS, and Android:

- `vectors/identity_v1.json` (P-256 identity encoding, self-signature, security code, ECDH/HKDF/AES-GCM seal)
- `vectors/connect_v1.json` (out-of-band connect link proofs)
- `vectors/contacts_v1.json` (DEK-encrypted pinned contacts list)
- `vectors/share_v2.json` (signed shares for passwords, documents, and vault items)
- `vectors/org_v1.json` (signed org membership ledger, vault grants, invite proofs, regrants)
- `vectors/org_ios_v1.json` and `vectors/org_android_v1.json` (end-to-end org transcripts produced by the iOS and Android test suites and verified by the web client)
- `vectors/totp_v1.json` (RFC 6238 codes, base32, URI canonicalization, Google Authenticator export)
- `vectors/text_utf8_v1.json` (how text becomes the bytes AES-GCM encrypts: written as plain UTF-8 once, read with the web's lenient decoder that also opens text older web builds encoded twice)
- `vectors/edata_bind_v1.json` (login fields bound to their login: AES-GCM associated data naming the login and the field, and how a row is read so bound and unbound fields never mix)

## Run the tests yourself

Requires **Node.js 20+** and **Python 3.12+** (with `cryptography` and `pytest`).

### JavaScript / Web Crypto suite

```bash
node tests/js/kdf_and_gcm.mjs
node tests/js/identity_vectors.mjs
node tests/js/connect.mjs
node tests/js/contacts.mjs
node tests/js/shares.mjs
node tests/js/orgs.mjs
node tests/js/totp.mjs
```

### Python reference suite

```bash
pip install cryptography pytest
pytest tests/python/ -v
```

## Security reporting

If you find a flaw in any cryptographic construction, byte layout, or implementation here, please report it to [security@ironcrypto.com](mailto:security@ironcrypto.com). See [SECURITY.md](SECURITY.md) for details.

## License

MIT License. See [LICENSE](LICENSE).
