// Thin [JSImport] shim over the Web Crypto API used by the BlazorCrypto library.
// Every function maps directly onto crypto / crypto.subtle; the only extra work done here is
//  * converting ArrayBuffer results into Uint8Array so .NET can marshal them to byte[],
//  * tagging thrown errors with their DOMException name so .NET can surface it.

const ERROR_TAG = "[WebCrypto:";

function tagError(e) {
    const name = (e && e.name) || "Error";
    const message = (e && e.message) || String(e);
    return new Error(`${ERROR_TAG}${name}] ${message}`);
}

async function run(fn) {
    try {
        return await fn();
    } catch (e) {
        throw tagError(e);
    }
}

const subtle = () => globalThis.crypto.subtle;
const bytes = (buffer) => new Uint8Array(buffer);

// ---- helpers -------------------------------------------------------------------------------

export function createObject() {
    return {};
}

export function toByteArray(value) {
    return value;
}

export function describeKey(key) {
    if (!(key instanceof CryptoKey)) {
        throw new TypeError("The object is not a CryptoKey.");
    }

    const algorithm = {};
    for (const prop in key.algorithm) {
        const value = key.algorithm[prop];
        if (value instanceof Uint8Array) {
            algorithm[prop] = Array.from(value);
        } else if (value !== null && typeof value === "object" && "name" in value) {
            // Nested KeyAlgorithm, e.g. `hash: { name: "SHA-256" }`.
            algorithm[prop] = value.name;
        } else {
            algorithm[prop] = value;
        }
    }
    return JSON.stringify({
        type: key.type,
        extractable: key.extractable,
        usages: key.usages,
        algorithm,
    });
}

// ---- Crypto --------------------------------------------------------------------------------

export function getRandomValues(view) {
    try {
        const buffer = new Uint8Array(view.length);
        globalThis.crypto.getRandomValues(buffer);
        view.set(buffer);
    } catch (e) {
        throw tagError(e);
    }
}

export function randomUUID() {
    try {
        return globalThis.crypto.randomUUID();
    } catch (e) {
        throw tagError(e);
    }
}

// ---- SubtleCrypto --------------------------------------------------------------------------

export const encrypt = (algorithm, key, data) =>
    run(async () => bytes(await subtle().encrypt(algorithm, key, data)));

export const decrypt = (algorithm, key, data) =>
    run(async () => bytes(await subtle().decrypt(algorithm, key, data)));

export const sign = (algorithm, key, data) =>
    run(async () => bytes(await subtle().sign(algorithm, key, data)));

export const verify = (algorithm, key, signature, data) =>
    run(() => subtle().verify(algorithm, key, signature, data));

export const digest = (algorithm, data) =>
    run(async () => bytes(await subtle().digest(algorithm, data)));

export const generateKey = (algorithm, extractable, usages) =>
    run(() => subtle().generateKey(algorithm, extractable, usages));

export const deriveKey = (algorithm, baseKey, derivedKeyType, extractable, usages) =>
    run(() => subtle().deriveKey(algorithm, baseKey, derivedKeyType, extractable, usages));

export const deriveBits = (algorithm, baseKey, length) =>
    run(async () => bytes(await subtle().deriveBits(algorithm, baseKey, length)));

export const importKey = (format, keyData, algorithm, extractable, usages) =>
    run(() => subtle().importKey(format, keyData, algorithm, extractable, usages));

export const importJwk = (json, algorithm, extractable, usages) =>
    run(() => subtle().importKey("jwk", JSON.parse(json), algorithm, extractable, usages));

export const exportKey = (format, key) =>
    run(async () => bytes(await subtle().exportKey(format, key)));

export const exportJwk = (key) =>
    run(async () => JSON.stringify(await subtle().exportKey("jwk", key)));

export const wrapKey = (format, key, wrappingKey, wrapAlgorithm) =>
    run(async () => bytes(await subtle().wrapKey(format, key, wrappingKey, wrapAlgorithm)));

export const unwrapKey = (format, wrappedKey, unwrappingKey, unwrapAlgorithm, unwrappedKeyAlgorithm, extractable, usages) =>
    run(() => subtle().unwrapKey(format, wrappedKey, unwrappingKey, unwrapAlgorithm, unwrappedKeyAlgorithm, extractable, usages));
