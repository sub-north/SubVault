import { decryptPayload, fromBase64 } from './crypto';
import { parseEncryptedVaultBackup } from './sync';
import type { VaultEnvelope, VaultPayload, WrappedKeyRecord } from '../types/vault';

export async function readBackup(file: File): Promise<VaultEnvelope> {
  if (!file.size || file.size > 32 * 1024 * 1024) throw new Error('Invalid backup size.');
  const b = parseEncryptedVaultBackup(await file.text());
  const length = (s: string) => typeof s === 'string' ? fromBase64(s).length : -1;
  const wrapped = (w: WrappedKeyRecord) => length(w.iv) === 12 && length(w.ciphertext) === 48;
  if (typeof b.vaultId !== 'string' || !b.vaultId || b.vaultId.length > 128 ||
      !Number.isSafeInteger(b.kdfIterations) || b.kdfIterations < 100000 || b.kdfIterations > 2000000 ||
      length(b.salt) !== 16 || length(b.iv) !== 12 || length(b.ciphertext) < 17 ||
      !wrapped(b.wrappedByPassphrase) || !wrapped(b.wrappedByRecovery)) throw new Error('Invalid backup structure.');
  return b;
}

export async function authenticateBackup(b: VaultEnvelope, key: CryptoKey, id: string): Promise<VaultPayload> {
  if (b.vaultId !== id) throw new Error('Wrong vault.');
  const p = await decryptPayload(b.iv, b.ciphertext, key);
  const str = (value: unknown) => typeof value === 'string';
  const ids = new Set<string>();
  if (p.schemaVersion !== 1 || p.vaultId !== id || !str(p.deviceId) || !str(p.deviceName) ||
      !Array.isArray(p.folders) || !p.folders.every(str) || !Array.isArray(p.entries) ||
      !Array.isArray(p.trustedDevices) || !Number.isSafeInteger(p.autoLockMinutes) ||
      p.autoLockMinutes < 0 || p.autoLockMinutes > 1440 || !Number.isFinite(p.checkInIntervalDays))
    throw new Error('Invalid backup payload.');
  for (const e of p.entries) {
    if (![e.id,e.title,e.username,e.password,e.url,e.folder,e.notes].every(str) || !e.id || ids.has(e.id) ||
        typeof e.favorite !== 'boolean' || !Number.isFinite(e.createdAt) || !Number.isFinite(e.updatedAt) ||
        (e.deletedAt != null && !Number.isFinite(e.deletedAt)) ||
        !Array.isArray(e.backupCodes) || !e.backupCodes.every(c => str(c.id) && str(c.code) && typeof c.used === 'boolean') ||
        (e.totp != null && (!str(e.totp.secret) || !['SHA-1','SHA-256','SHA-512'].includes(e.totp.algorithm) ||
         ![6,8].includes(e.totp.digits) || !Number.isSafeInteger(e.totp.period) || e.totp.period <= 0 ||
         (e.totp.issuer != null && !str(e.totp.issuer)) || (e.totp.label != null && !str(e.totp.label)))))
      throw new Error('Invalid entry.');
    ids.add(e.id);
  }
  return p;
}
