/*-----------------------------------------------------------------------------
 * CryptoService centralizes all symmetric crypto operations and key management
 * so other modules don't call AesCtr3 directly. Switch algorithms here and the
 * rest of the app doesn't have to change.
 *---------------------------------------------------------------------------*/
var CryptoService = (function () {
    const KEY_TYPES = {
        MASTER: 'master',
        DATA: 'dek',
    };
    const ENC_VERSIONS = {
        LEGACY_CTR: 0,
        AES_GCM: 1,
        AES_GCM_PBKDF2_600K: 2,
    };
    // PBKDF2-HMAC-SHA256 iterations per enc_version. Hardcoded (never taken
    // from the server) so a tampered response cannot weaken key derivation.
    // Must stay in sync with the iOS and Android maps.
    const KDF_ITERATIONS = {
        1: 10000,
        2: 600000,
    };
    const MAX_SUPPORTED_ENC_VERSION = 2;
    // AES-256: every master key and DEK is exactly this long.
    const AES_KEY_SIZE_BYTES = 32;

    let defaultKeyType = KEY_TYPES.MASTER;
    let activeEncVersion = ENC_VERSIONS.LEGACY_CTR;
    let masterKey = null;
    let dataKey = null;

    function ensureKeyAvailable(key, label) {
        if (!key || !key.length) {
            throw new Error(`Encryption key (${label}) is not available`);
        }
        return key;
    }

    function resolveKey(options) {
        const prefs = options || {};
        if (prefs.key && prefs.key.length) {
            return prefs.key;
        }
        const selectedKeyType = prefs.keyType || defaultKeyType;
        if (selectedKeyType === KEY_TYPES.DATA) {
            if (dataKey && dataKey.length) {
                return dataKey;
            }
            return ensureKeyAvailable(masterKey, 'master');
        }
        if (selectedKeyType === KEY_TYPES.MASTER) {
            return ensureKeyAvailable(masterKey, 'master');
        }
        throw new Error(`Unsupported key type: ${selectedKeyType}`);
    }

    function resolveEncVersion(options) {
        const prefs = options || {};
        if (prefs.encVersion !== undefined && prefs.encVersion !== null) {
            const parsed = parseInt(prefs.encVersion, 10);
            if (!isNaN(parsed)) {
                return parsed;
            }
        }
        return activeEncVersion;
    }

    function selectCipher(encVersion) {
        return encVersion >= ENC_VERSIONS.AES_GCM ? AesGcm : AesCtr3;
    }

    async function encryptString(plaintext, options) {
        const key = resolveKey(options);
        const encVersion = resolveEncVersion(options);
        const cipher = selectCipher(encVersion);
        return cipher.encrypt(plaintext, key);
    }

    // AES-CTR is unauthenticated, so the legacy fallback below cannot tell "this
    // is v0 ciphertext" from "this is GCM ciphertext and I hold the wrong key":
    // the latter returns garbage instead of throwing. Callers reading data that
    // can only be v1 or newer should pass allowLegacyCtrFallback: false so a
    // wrong key surfaces as an error they can handle.
    async function decryptString(ciphertext, options) {
        const key = resolveKey(options);
        const encVersion = resolveEncVersion(options);
        const cipher = selectCipher(encVersion);
        const allowLegacy = (options || {}).allowLegacyCtrFallback !== false;
        try {
            return await cipher.decrypt(ciphertext, key);
        } catch (err) {
            if (allowLegacy && cipher !== AesCtr3) {
                try {
                    return await AesCtr3.decrypt(ciphertext, key);
                } catch (_) { /* ignore and fall through */ }
            }
            throw err;
        }
    }

    async function encryptBlob(blob, options) {
        const key = resolveKey(options);
        const encVersion = resolveEncVersion(options);
        const cipher = selectCipher(encVersion);
        return cipher.encryptBlob(blob, key);
    }

    async function decryptBlob(blob, mimeType, options) {
        const key = resolveKey(options);
        const encVersion = resolveEncVersion(options);
        const cipher = selectCipher(encVersion);
        try {
            return await cipher.decryptBlob(blob, key, mimeType);
        } catch (err) {
            if (cipher !== AesCtr3) {
                try {
                    return await AesCtr3.decryptBlob(blob, key, mimeType);
                } catch (_) { /* ignore and fall through */ }
            }
            throw err;
        }
    }

    async function generateKey() {
        return AesCtr3.generateKey();
    }

    async function getKeyFromMasterPassword(master_pwd, enc_version, salt) {
        const version = parseInt(enc_version, 10) || 0;
        if (version > 0) {
            const iterations = KDF_ITERATIONS[version];
            if (!iterations) {
                throw new Error(`Unsupported encryption version: ${version}`);
            }
            return AesCtr3.getKeyFromPwd(master_pwd, salt, iterations);
        }
        return AesCtr3.getKeyFromPwd(master_pwd);
    }

    function setMasterKey(keyBytes) {
        masterKey = keyBytes ? Array.from(keyBytes) : null;
    }

    function getMasterKey() {
        return masterKey;
    }

    function hasMasterKey() {
        return !!(masterKey && masterKey.length === AES_KEY_SIZE_BYTES && masterKey.some((b) => b !== 0));
    }

    function clearMasterKey() {
        if (masterKey && masterKey.length) {
            for (let i = 0; i < masterKey.length; i++) {
                masterKey[i] = 0;
            }
        }
        masterKey = null;
    }

    function setDataKey(keyBytes) {
        dataKey = keyBytes ? Array.from(keyBytes) : null;
    }

    function getDataKey() {
        return dataKey;
    }

    function clearDataKey() {
        dataKey = null;
    }

    return {
        KEY_TYPES,
        setDefaultKeyType: (type) => { defaultKeyType = type; },
        getDefaultKeyType: () => defaultKeyType,
        generateKey,
        getKeyFromMasterPassword,
        encryptString,
        decryptString,
        encryptBlob,
        decryptBlob,
        setMasterKey,
        getMasterKey,
        hasMasterKey,
        clearMasterKey,
        setDataKey,
        getDataKey,
        clearDataKey,
        ENC_VERSIONS,
        MAX_SUPPORTED_ENC_VERSION,
        AES_KEY_SIZE_BYTES,
        setActiveEncVersion: (version) => { activeEncVersion = parseInt(version, 10) || 0; },
        getActiveEncVersion: () => activeEncVersion,
    };
})();
