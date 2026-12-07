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

AesGcm.encrypt = async function (plaintext, key) {
    const iv = generateIv();
    const data = new TextEncoder().encode(Utf8.encode(plaintext));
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
    const decStr = new TextDecoder().decode(new Uint8Array(decBuffer));
    return Utf8.decode(decStr);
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
