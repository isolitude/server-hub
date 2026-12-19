import type { PinnedHostKeyRecord } from '../types/wasm';

const DB_NAME = 'server-hub-terminal-trust-v1';
const DB_VERSION = 1;
const STORE_NAME = 'host_keys';

function openTrustDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const idb = globalThis.indexedDB;
    if (!idb) {
      reject(new Error('IndexedDB is unavailable in this environment'));
      return;
    }

    const req = idb.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'nodeId' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open host key database'));
  });
}

function runTx<T>(
  mode: IDBTransactionMode,
  fn: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  return openTrustDB().then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, mode);
        const store = tx.objectStore(STORE_NAME);
        let result: T;
        let hasResult = false;
        const req = fn(store);
        req.onsuccess = () => {
          result = req.result;
          hasResult = true;
        };
        req.onerror = () => reject(req.error ?? new Error('IndexedDB request failed'));
        tx.oncomplete = () => {
          db.close();
          resolve(hasResult ? result : (undefined as T));
        };
        tx.onerror = () => {
          db.close();
          reject(tx.error ?? new Error('IndexedDB transaction failed'));
        };
        tx.onabort = () => {
          db.close();
          reject(tx.error ?? new Error('IndexedDB transaction aborted'));
        };
      }),
  );
}

export async function getHostKey(nodeId: string): Promise<PinnedHostKeyRecord | null> {
  const result = await runTx<PinnedHostKeyRecord | undefined>('readonly', (store) =>
    store.get(nodeId),
  );
  return result ?? null;
}

export async function saveHostKey(record: PinnedHostKeyRecord): Promise<void> {
  if (!record.nodeId || !record.keyType || !record.fingerprint || !record.publicKeyBase64) {
    throw new Error('Incomplete host key record');
  }
  await runTx('readwrite', (store) => store.put(record));
}

export async function deleteHostKey(nodeId: string): Promise<void> {
  await runTx('readwrite', (store) => store.delete(nodeId));
}

export async function listHostKeys(): Promise<PinnedHostKeyRecord[]> {
  const items = await runTx<PinnedHostKeyRecord[]>('readonly', (store) => store.getAll());
  return (items ?? []).sort((a, b) => a.nodeId.localeCompare(b.nodeId));
}

export async function clearAllHostKeys(): Promise<void> {
  await runTx('readwrite', (store) => store.clear());
}
