/*-----------------------------------------------------------------------------
 * AES-GCM encryption helpers using Web Crypto API.
 * Format: base64(iv || cipherTextWithAuthTag) for strings, or Uint8Array for bytes.
 *---------------------------------------------------------------------------*/
var AesGcm = {};  // namespace

function concatArrays(a, b) {
    const out = new Uint8Array(a.length + b.length);
    out.set(a);
    out.set(b, a.length);
    return out;
}

function generateIv() {
    return crypto.getRandomValues(new Uint8Array(12)); // 96-bit IV recommended for GCM
}

// Text to the bytes that are encrypted: plain UTF-8, as iOS, Android and the extension write it (IC-125).
// Until IC-125 the web ran Utf8.encode first, so text past U+007F was stored as UTF-8 twice.
AesGcm.encodeText = function (text) {
    return new TextEncoder().encode(text);
}

// Decrypted bytes to text: UTF-8, then Utf8.decode, which undoes a second encoding where the text looks
// like one. That reads both what the web wrote before IC-125 and plain UTF-8; the iOS and Android apps
// read the same way. The rule is pinned by tests/vectors/text_utf8_v1.json.
AesGcm.decodeText = function (bytes) {
    return Utf8.decode(new TextDecoder().decode(bytes));
}

AesGcm.encrypt = async function (plaintext, key) {
    const iv = generateIv();
    const data = AesGcm.encodeText(plaintext);
    const keyU8 = Uint8Array.from(key);
    const aesKey = await crypto.subtle.importKey('raw', keyU8, { name: 'AES-GCM' }, false, ['encrypt']);
    const encBuffer = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, data);
    const payload = concatArrays(iv, new Uint8Array(encBuffer));
    return byteArrayToBase64(payload);
}

AesGcm.decrypt = async function (ciphertext, key) {
    const combined = base64ToByteArray(ciphertext);
    if (!combined || combined.length < 13) return "";
    const iv = new Uint8Array(combined.slice(0, 12));
    const payload = new Uint8Array(combined.slice(12));
    const keyU8 = Uint8Array.from(key);
    const aesKey = await crypto.subtle.importKey('raw', keyU8, { name: 'AES-GCM' }, false, ['decrypt']);
    const decBuffer = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, payload);
    return AesGcm.decodeText(new Uint8Array(decBuffer));
}

/*-----------------------------------------------------------------------------
 * Login fields bound to their login (PRJ-038), pinned by tests/vectors/edata_bind_v1.json.
 * A bound field is AES-GCM under the DEK with associated data enc("ic-edata-v1", uid, field): each part a
 * 4-byte big-endian length then its UTF-8 bytes. Moved to another login or another field, it fails its tag.
 *---------------------------------------------------------------------------*/
AesGcm.EDATA_FIELDS = ['title', 'url', 'username', 'pwd', 'notes'];

AesGcm.edataAad = function (uid, field) {
    const parts = ['ic-edata-v1', uid, field].map((p) => new TextEncoder().encode(p));
    const out = new Uint8Array(parts.reduce((n, p) => n + 4 + p.length, 0));
    const view = new DataView(out.buffer);
    let at = 0;
    for (const p of parts) {
        view.setUint32(at, p.length);
        out.set(p, at + 4);
        at += 4 + p.length;
    }
    return out;
}

// The field's text, or null when it does not open bound to this login and field.
async function openBoundField(aesKey, uid, field, ciphertext) {
    let combined;
    try { combined = base64ToByteArray(ciphertext); } catch (_) { return null; }
    if (!combined || combined.length < 28) return null;
    try {
        const plain = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: new Uint8Array(combined.slice(0, 12)), additionalData: AesGcm.edataAad(uid, field) },
            aesKey, new Uint8Array(combined.slice(12)));
        return AesGcm.decodeText(new Uint8Array(plain));
    } catch (_) {
        return null;
    }
}

// Reads a login row bound, or returns null when the row is not bound and is to be read as before.
// The first non-empty field decides: if the row has a uid and that field opens bound, every field opens bound
// or reads as empty, and nothing in the row is read any other way. A row never mixes bound and unbound fields.
AesGcm.openBoundLogin = async function (row, key) {
    if (!row || !row.uid || !key || !key.length) return null;
    const first = AesGcm.EDATA_FIELDS.find((f) => row[f]);
    if (!first) return null;
    const aesKey = await crypto.subtle.importKey('raw', Uint8Array.from(key), { name: 'AES-GCM' }, false, ['decrypt']);
    const firstText = await openBoundField(aesKey, row.uid, first, row[first]);
    if (firstText === null) return null;
    const out = {};
    for (const f of AesGcm.EDATA_FIELDS) {
        if (f === first) out[f] = firstText;
        else out[f] = row[f] ? ((await openBoundField(aesKey, row.uid, f, row[f])) ?? '') : '';
    }
    return out;
}

// A whole number written in digits only; anything else (missing, "yes", "1.5", "-1") counts as 0.
AesGcm.wholeNumber = function (value) {
    if (value === null || value === undefined) return 0;
    const text = String(value);
    return /^[0-9]+$/.test(text) ? parseInt(text, 10) : 0;
}

// Does this write seal the login's fields bound? One decision for every writer (PRJ-038 Phase 3), pinned by
// the write section of tests/vectors/edata_bind_v1.json.
// Full write (all five fields): bound when the edata_bind_version setting >= 1, enc_version >= 1, a DEK is
// held and the login has a uid. Partial write (changed fields only): bound when its row is already bound.
AesGcm.shouldBindLogin = function ({ setting, encVersion, hasDek, hasUid, partial = false, rowBound = false }) {
    if (partial) return !!rowBound && !!hasDek && !!hasUid;
    return AesGcm.wholeNumber(setting) >= 1 && AesGcm.wholeNumber(encVersion) >= 1 && !!hasDek && !!hasUid;
}

// Seals all five fields of a login bound to its uid, as AesGcm.openBoundLogin reads them. `ivs` (field to
// 12 bytes) is for tests only; production always draws a fresh random IV per field.
AesGcm.sealBoundLogin = async function (fields, uid, key, ivs) {
    const aesKey = await crypto.subtle.importKey('raw', Uint8Array.from(key), { name: 'AES-GCM' }, false, ['encrypt']);
    const out = {};
    for (const f of AesGcm.EDATA_FIELDS) {
        const iv = ivs && ivs[f] ? Uint8Array.from(ivs[f]) : generateIv();
        const enc = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv, additionalData: AesGcm.edataAad(uid, f) },
            aesKey, AesGcm.encodeText(fields[f] ?? ''));
        out[f] = byteArrayToBase64(concatArrays(iv, new Uint8Array(enc)));
    }
    return out;
}

AesGcm.encryptBytes = async function (plainBytes, key) {
    const iv = generateIv();
    const keyU8 = Uint8Array.from(key);
    const aesKey = await crypto.subtle.importKey('raw', keyU8, { name: 'AES-GCM' }, false, ['encrypt']);
    const encBuffer = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plainBytes);
    return concatArrays(iv, new Uint8Array(encBuffer));
}

AesGcm.decryptBytes = async function (cipherBytes, key) {
    if (!cipherBytes || cipherBytes.length < 13) return new Uint8Array(0);
    const iv = cipherBytes.subarray(0, 12);
    const payload = cipherBytes.subarray(12);
    const keyU8 = Uint8Array.from(key);
    const aesKey = await crypto.subtle.importKey('raw', keyU8, { name: 'AES-GCM' }, false, ['decrypt']);
    const decBuffer = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, payload);
    return new Uint8Array(decBuffer);
}

AesGcm.encryptBlob = async function (blob, key) {
    const ab = await blob.arrayBuffer();
    const encBytes = await AesGcm.encryptBytes(new Uint8Array(ab), key);
    return new Blob([encBytes], { type: 'application/octet-stream' });
}

AesGcm.decryptBlob = async function (encBlob, key, mimeType) {
    const ab = await encBlob.arrayBuffer();
    const plainBytes = await AesGcm.decryptBytes(new Uint8Array(ab), key);
    return new Blob([plainBytes], { type: mimeType || 'application/octet-stream' });
}
