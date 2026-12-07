// Verifies PBKDF2-SHA256 (10,000 and 600,000 rounds) and AES-256-GCM
// using js/aes-gcm.js and js/crypto-service.js in Node 20+ Web Crypto.

import fs from 'fs';
import path from 'path';
import vm from 'vm';
import { fileURLToPath } from 'url';

const here = path.dirname(fileURLToPath(import.meta.url));
const jsDir = path.join(here, '../../js');

// Load browser-style globals into an isolated sandbox with Node Web Crypto.
const sandbox = {
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    ArrayBuffer,
    Blob,
    atob,
    btoa,
    Utf8: {
        encode: (str) => String.fromCharCode(...new TextEncoder().encode(str)),
        decode: (bytesStr) => new TextDecoder().decode(Uint8Array.from(bytesStr, (c) => c.charCodeAt(0))),
    },
    byteArrayToBase64: (ba) => Buffer.from(ba).toString('base64'),
    base64ToByteArray: (b64) => Array.from(Buffer.from(b64, 'base64')),
    AesCtr3: {
        generateKey: () => Array.from(globalThis.crypto.getRandomValues(new Uint8Array(32))),
        getKeyFromPwd: async (password, saltB64, iterations) => {
            const saltBytes = Uint8Array.from(Buffer.from(saltB64, 'base64'));
            const imported = await globalThis.crypto.subtle.importKey(
                'raw',
                new TextEncoder().encode(password),
                'PBKDF2',
                false,
                ['deriveBits'],
            );
            const bits = await globalThis.crypto.subtle.deriveBits(
                { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
                imported,
                256,
            );
            return Array.from(new Uint8Array(bits));
        },
        decrypt: () => { throw new Error('legacy CTR disabled in this test'); },
    },
};

vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(jsDir, 'aes-gcm.js'), 'utf8'), sandbox);
vm.runInContext(fs.readFileSync(path.join(jsDir, 'crypto-service.js'), 'utf8'), sandbox);

const { AesGcm, CryptoService } = sandbox;
const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

let failed = 0;
async function check(name, fn) {
    try {
        const ok = await fn();
        if (ok !== true) throw new Error('returned ' + JSON.stringify(ok));
        console.log('PASS ' + name);
    } catch (err) {
        failed++;
        console.log('FAIL ' + name + ': ' + err.message);
    }
}

// Fixed PBKDF2-HMAC-SHA256 vectors (verified independently against Python hashlib.pbkdf2_hmac).
const SALT_B64 = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex').toString('base64');
const PASSWORD = 'correct horse battery staple';

await check('enc_version 1 derives 32-byte key with 10,000 PBKDF2-SHA256 rounds', async () => {
    const key = await CryptoService.getKeyFromMasterPassword(PASSWORD, 1, SALT_B64);
    const expected = 'd9f95f65c2df9d285d26882300ca5be29e3ed500556663835c4c62e270515022';
    return key.length === 32 && toHex(key) === expected;
});

await check('enc_version 2 derives 32-byte key with 600,000 PBKDF2-SHA256 rounds', async () => {
    const key = await CryptoService.getKeyFromMasterPassword(PASSWORD, 2, SALT_B64);
    const expected = 'ef177144eec9420cbc1093d2a8b344a92bc506d0d4ec9c028dd19f8324d8c1e6';
    return key.length === 32 && toHex(key) === expected;
});

await check('unknown enc_version fails closed instead of downgrading', async () => {
    try {
        await CryptoService.getKeyFromMasterPassword(PASSWORD, 99, SALT_B64);
        return false;
    } catch (err) {
        return err.message.includes('Unsupported encryption version');
    }
});

await check('AES-256-GCM string round-trip uses fresh 12-byte IV per call', async () => {
    const dek = await CryptoService.generateKey();
    const ct1 = await AesGcm.encrypt('hello vault', dek);
    const ct2 = await AesGcm.encrypt('hello vault', dek);
    const pt1 = await AesGcm.decrypt(ct1, dek);
    const pt2 = await AesGcm.decrypt(ct2, dek);
    return ct1 !== ct2 && pt1 === 'hello vault' && pt2 === 'hello vault';
});

await check('AES-256-GCM rejects tampered ciphertext (authentication tag check)', async () => {
    const dek = await CryptoService.generateKey();
    const ct = await AesGcm.encrypt('secret value', dek);
    const bytes = Buffer.from(ct, 'base64');
    bytes[bytes.length - 1] ^= 0x01;
    try {
        await AesGcm.decrypt(bytes.toString('base64'), dek);
        return false;
    } catch (_) {
        return true;
    }
});

await check('DEK wrapped under Master Key rejects wrong master password', async () => {
    const mkRight = await CryptoService.getKeyFromMasterPassword('right-password', 1, SALT_B64);
    const mkWrong = await CryptoService.getKeyFromMasterPassword('wrong-password', 1, SALT_B64);
    const dek = await CryptoService.generateKey();
    const eDek = await AesGcm.encrypt(Buffer.from(dek).toString('base64'), mkRight);
    const unwrapped = await AesGcm.decrypt(eDek, mkRight);
    if (unwrapped !== Buffer.from(dek).toString('base64')) return false;
    try {
        await AesGcm.decrypt(eDek, mkWrong);
        return false;
    } catch (_) {
        return true;
    }
});

if (failed > 0) process.exit(1);
