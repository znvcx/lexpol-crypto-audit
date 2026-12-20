/**
 * Petit magasin IndexedDB pour objets `CryptoKey` non extractibles (clone structuré).
 * Si IndexedDB est indisponible (navigation privée stricte, tests jsdom), les valeurs
 * restent en mémoire pour la durée de la page.
 */

const DB_NAME = 'lexpol_studio_vault';
const STORE = 'keys';

const memoryFallback = new Map<string, unknown>();
let dbPromise: Promise<IDBDatabase | null> | null = null;

function openDb(): Promise<IDBDatabase | null> {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve) => {
    try {
      if (typeof indexedDB === 'undefined') return resolve(null);
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
      req.onblocked = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
  return dbPromise;
}

function run<T>(
  mode: IDBTransactionMode,
  op: (store: IDBObjectStore) => IDBRequest
): Promise<T | undefined> {
  return openDb().then(
    (db) =>
      new Promise<T | undefined>((resolve, reject) => {
        if (!db) return resolve(undefined);
        let settled = false;
        let result: T | undefined;
        const fail = (err: unknown) => {
          if (settled) return;
          settled = true;
          reject(err instanceof Error ? err : new Error(String(err ?? 'IndexedDB transaction failed')));
        };
        try {
          const tx = db.transaction(STORE, mode);
          const req = op(tx.objectStore(STORE));
          req.onsuccess = () => {
            result = req.result as T;
          };
          req.onerror = () => fail(req.error ?? tx.error ?? new Error('IndexedDB request failed'));
          tx.oncomplete = () => {
            if (settled) return;
            settled = true;
            resolve(result);
          };
          tx.onerror = () => fail(tx.error ?? req.error ?? new Error('IndexedDB transaction error'));
          tx.onabort = () => fail(tx.error ?? new Error('IndexedDB transaction aborted'));
        } catch (err) {
          fail(err);
        }
      })
  );
}

export async function deviceStoreGet<T>(key: string): Promise<T | undefined> {
  const db = await openDb();
  if (!db) return memoryFallback.get(key) as T | undefined;
  return run<T>('readonly', (s) => s.get(key));
}

/**
 * Indique si le magasin de clés d'appareil peut conserver les `CryptoKey` entre deux chargements.
 * En navigateur réel (`indexedDB` défini), retourne `false` lorsque IndexedDB est bloqué ou
 * indisponible (navigation privée stricte, stockage corrompu). En environnement de test sans API
 * `indexedDB` (jsdom), le repli mémoire fait foi.
 */
export async function canPersistDeviceKeys(): Promise<boolean> {
  if (typeof indexedDB === 'undefined') return true;
  const db = await openDb();
  return db !== null;
}

export async function deviceStoreSet(key: string, value: unknown): Promise<void> {
  const db = await openDb();
  if (!db) {
    memoryFallback.set(key, value);
    return;
  }
  await run('readwrite', (s) => s.put(value, key));
}

/**
 * Écrit seulement si la clé est absente. Retourne `true` si cet appel a écrit la valeur, `false` si une
 * valeur existait déjà (écrite par un autre onglet) : l'appelant relit alors la valeur en place.
 */
export async function deviceStoreAdd(key: string, value: unknown): Promise<boolean> {
  const db = await openDb();
  if (!db) {
    if (memoryFallback.has(key)) return false;
    memoryFallback.set(key, value);
    return true;
  }
  return new Promise<boolean>((resolve, reject) => {
    let settled = false;
    let added = false;
    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      reject(err instanceof Error ? err : new Error(String(err ?? 'IndexedDB add failed')));
    };
    try {
      const tx = db.transaction(STORE, 'readwrite');
      const req = tx.objectStore(STORE).add(value, key);
      req.onsuccess = () => {
        added = true;
      };
      req.onerror = (event) => {
        const err = req.error;
        if (err?.name === 'ConstraintError') {
          event.preventDefault(); // clé déjà présente (autre onglet) : pas une erreur fatale
          added = false;
          return;
        }
        fail(err ?? tx.error ?? new Error('IndexedDB add failed'));
      };
      tx.oncomplete = () => {
        if (settled) return;
        settled = true;
        resolve(added);
      };
      tx.onerror = () => fail(tx.error ?? req.error ?? new Error('IndexedDB transaction error'));
      tx.onabort = () => fail(tx.error ?? new Error('IndexedDB transaction aborted'));
    } catch (err) {
      fail(err);
    }
  });
}

export async function deviceStoreDelete(key: string): Promise<void> {
  const db = await openDb();
  if (db) await run('readwrite', (s) => s.delete(key));
  memoryFallback.delete(key);
}

/** Supprime toutes les entrées dont la clé commence par `prefix`. */
export async function deviceStoreDeletePrefix(prefix: string): Promise<void> {
  const db = await openDb();
  if (db) {
    const keys = (await run<IDBValidKey[]>('readonly', (s) => s.getAllKeys())) || [];
    const matching = keys.filter((k): k is string => typeof k === 'string' && k.startsWith(prefix));
    if (matching.length > 0) {
      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const fail = (err: unknown) => {
          if (settled) return;
          settled = true;
          reject(err instanceof Error ? err : new Error(String(err ?? 'IndexedDB delete failed')));
        };
        try {
          const tx = db.transaction(STORE, 'readwrite');
          const store = tx.objectStore(STORE);
          for (const k of matching) {
            const req = store.delete(k);
            req.onerror = () => fail(req.error ?? tx.error ?? new Error('IndexedDB delete failed'));
          }
          tx.oncomplete = () => {
            if (settled) return;
            settled = true;
            resolve();
          };
          tx.onerror = () => fail(tx.error ?? new Error('IndexedDB transaction error'));
          tx.onabort = () => fail(tx.error ?? new Error('IndexedDB transaction aborted'));
        } catch (err) {
          fail(err);
        }
      });
    }
  }
  for (const k of Array.from(memoryFallback.keys()))
    if (k.startsWith(prefix)) memoryFallback.delete(k);
}

/** Réinitialise le handle IndexedDB en cache (tests uniquement). */
export function _resetDeviceStoreForTests(): void {
  dbPromise = null;
  memoryFallback.clear();
}
