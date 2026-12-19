// Device key storage for BlazorCrypto.Messaging (docs/messaging-design.md, section 5.2).
// Each record is { key: CryptoKey, failedAttempts: number }, stored under the device key ID.
// IndexedDB keeps the CryptoKey object itself, so a non-extractable key's bytes can't be read by any script.

const databaseName = "BlazorCrypto.Messaging";
const storeName = "deviceKeys";

let database;

function request(req) {
    return new Promise((resolve, reject) => {
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
    });
}

function open() {
    database ??= new Promise((resolve, reject) => {
        const req = indexedDB.open(databaseName, 1);
        req.onupgradeneeded = () => req.result.createObjectStore(storeName);
        req.onsuccess = () => {
            const db = req.result;
            // Another tab upgrading the database: close so it isn't blocked; the next call reopens.
            db.onversionchange = () => { db.close(); database = undefined; };
            resolve(db);
        };
        req.onerror = () => { database = undefined; reject(req.error); };
        req.onblocked = () => { database = undefined; reject(new Error("The device key database is blocked by another tab.")); };
    });
    return database;
}

// Runs `action(store)` in one transaction and resolves with its result once the transaction has committed.
async function transaction(mode, action) {
    const db = await open();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, mode);
        let result;
        tx.oncomplete = () => resolve(result);
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error ?? new Error("The device key transaction was aborted."));
        action(tx.objectStore(storeName), value => { result = value; });
    });
}

export async function createDeviceKey(id) {
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    await transaction("readwrite", store => { store.add({ key, failedAttempts: 0 }, id); });
}

export async function getDeviceKey(id) {
    const record = await transaction("readonly", (store, setResult) => {
        store.get(id).onsuccess = e => setResult(e.target.result);
    });
    return record?.key ?? null;
}

// Returns the new count, or -1 if there is no such key.
export function recordFailedAttempt(id) {
    return transaction("readwrite", (store, setResult) => {
        store.get(id).onsuccess = e => {
            const record = e.target.result;
            if (!record) {
                setResult(-1);
                return;
            }

            record.failedAttempts += 1;
            store.put(record, id);
            setResult(record.failedAttempts);
        };
    });
}

export function resetFailedAttempts(id) {
    return transaction("readwrite", store => {
        store.get(id).onsuccess = e => {
            const record = e.target.result;
            if (record && record.failedAttempts !== 0) {
                record.failedAttempts = 0;
                store.put(record, id);
            }
        };
    });
}

export function deleteDeviceKey(id) {
    return transaction("readwrite", store => { store.delete(id); });
}
