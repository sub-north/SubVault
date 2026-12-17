import type { WindowsHelloRecord } from './windowsHello';
import type { VaultEnvelope } from '../types/vault';

const DB_NAME = 'sub-vault-local-db';
const DB_VERSION = 1;
const STORE_VAULT = 'vault';
const STORE_KEYS = 'keys';

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_VAULT)) {
        db.createObjectStore(STORE_VAULT);
      }
      if (!db.objectStoreNames.contains(STORE_KEYS)) {
        db.createObjectStore(STORE_KEYS);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Unable to open local IndexedDB storage.'));
  });
}

async function idbGet<T>(storeName: string, key: string): Promise<T | undefined> {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const store = tx.objectStore(storeName);
    const req = store.get(key);
    req.onsuccess = () => resolve(req.result as T | undefined);
    req.onerror = () => reject(req.error ?? new Error('Failed reading local vault storage.'));
  });
}

async function idbPut<T>(storeName: string, key: string, value: T): Promise<void> {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    const store = tx.objectStore(storeName);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onabort = () => { db.close(); reject(tx.error ?? new Error('Failed saving to local vault storage.')); };
    try {
      store.put(value, key);
      if (storeName === STORE_VAULT && key === 'primary') store.delete('before-restore');
    } catch { tx.abort(); }
  });
}

async function idbDelete(storeName: string, key: string): Promise<void> {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    const store = tx.objectStore(storeName);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onabort = () => { db.close(); reject(tx.error ?? new Error('Failed deleting from local vault storage.')); };
    store.delete(key);
    if (storeName === STORE_VAULT && key === 'primary') store.delete('before-restore');
  });
}

export function isTauriDesktopApp(): boolean {
  return typeof window !== 'undefined' && typeof window.__TAURI_INTERNALS__?.invoke === 'function';
}

export async function openTauriDataFolder(): Promise<void> {
  if (!isTauriDesktopApp()) return;
  await window.__TAURI_INTERNALS__!.invoke<string>('open_data_folder');
}

export async function loadVaultEnvelope(): Promise<VaultEnvelope | undefined> {
  if (isTauriDesktopApp()) {
    const fileVault = await window.__TAURI_INTERNALS__!.invoke<VaultEnvelope | null>('read_vault');
    if (fileVault) return fileVault;
  }
  return idbGet<VaultEnvelope>(STORE_VAULT, 'primary');
}

export async function saveVaultEnvelope(envelope: VaultEnvelope): Promise<void> {
  if (isTauriDesktopApp()) {
    await window.__TAURI_INTERNALS__!.invoke('write_vault', { envelope });
  }
  await idbPut(STORE_VAULT, 'primary', envelope);
}

export async function clearVaultStorage(): Promise<void> {
  if (isTauriDesktopApp()) {
    await window.__TAURI_INTERNALS__!.invoke('clear_vault');
  }
  const existing = await idbGet<VaultEnvelope>(STORE_VAULT, 'primary');
  if (existing) await removeWindowsHelloRecord(existing.vaultId);
  await idbDelete(STORE_VAULT, 'primary');
  await idbDelete(STORE_KEYS, 'biometric-local-wrap');
}

export async function saveBiometricLocalWrappingKey(key: CryptoKey): Promise<void> {
  await idbPut(STORE_KEYS, 'biometric-local-wrap', key);
}

export async function loadBiometricLocalWrappingKey(): Promise<CryptoKey | undefined> {
  return idbGet<CryptoKey>(STORE_KEYS, 'biometric-local-wrap');
}

export async function deleteBiometricLocalWrappingKey(): Promise<void> {
  await idbDelete(STORE_KEYS, 'biometric-local-wrap');
}

export async function checkPersistentStorage(): Promise<boolean> {
  if (typeof navigator === 'undefined' || !navigator.storage?.persisted) {
    return false;
  }
  try {
    return await navigator.storage.persisted();
  } catch {
    return false;
  }
}

export async function requestPersistentStorage(): Promise<boolean> {
  if (typeof navigator === 'undefined' || !navigator.storage?.persist) {
    return false;
  }
  try {
    const already = await checkPersistentStorage();
    if (already) return true;
    return await navigator.storage.persist();
  } catch {
    return false;
  }
}


const windowsHelloRecordKey = (vaultId: string) => 'windows-hello-prf-v1:' + vaultId;
export function loadWindowsHelloRecord(vaultId: string): Promise<WindowsHelloRecord | undefined> {
  return idbGet<WindowsHelloRecord>(STORE_KEYS, windowsHelloRecordKey(vaultId));
}
async function mutateWindowsHelloRecord(vaultId: string, record?: WindowsHelloRecord): Promise<void> {
  const db = await openDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_KEYS,'readwrite');
      tx.oncomplete=()=>resolve();
      tx.onabort=()=>reject(tx.error ?? new Error('Unable to update local Windows Hello settings.'));
      const store=tx.objectStore(STORE_KEYS);
      if(record) store.put(record,windowsHelloRecordKey(vaultId));
      else store.delete(windowsHelloRecordKey(vaultId));
    });
  } finally { db.close(); }
}
export function saveWindowsHelloRecord(vaultId: string, record: WindowsHelloRecord): Promise<void> {
  return mutateWindowsHelloRecord(vaultId,record);
}
export function removeWindowsHelloRecord(vaultId: string): Promise<void> {
  return mutateWindowsHelloRecord(vaultId);
}


// This rollback is encrypted, local, and expires at the next primary write.
export function previousRestore(): Promise<VaultEnvelope | undefined> {
  return idbGet<VaultEnvelope>(STORE_VAULT, 'before-restore');
}

export async function commitRestore(expected: VaultEnvelope | undefined, next: VaultEnvelope, undo = false): Promise<void> {
  if (isTauriDesktopApp()) throw new Error('Transactional restore unavailable in this build.');
  const db = await openDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_VAULT, 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onabort = () => reject(new Error('Vault changed or storage unavailable.'));
      const store = tx.objectStore(STORE_VAULT);
      const current = store.get('primary');
      const previous = store.get('before-restore');
      previous.onsuccess = () => {
        try {
          if (JSON.stringify(current.result) !== JSON.stringify(expected) ||
              (undo && JSON.stringify(previous.result) !== JSON.stringify(next))) {
            tx.abort(); return;
          }
          if (expected && !undo) store.put(expected, 'before-restore');
          else store.delete('before-restore');
          store.put(next, 'primary');
        } catch { tx.abort(); }
      };
    });
  } finally { db.close(); }
}
