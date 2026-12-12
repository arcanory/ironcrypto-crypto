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
