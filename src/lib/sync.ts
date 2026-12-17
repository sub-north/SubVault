import type {
  TrustedDevice,
  VaultEnvelope,
  VaultEntry,
  VaultPayload,
} from '../types/vault';
export interface MergeResult {
  mergedPayload: VaultPayload;
  addedCount: number;
  updatedCount: number;
  deletedCount: number;
}

export function mergeVaultPayloads(local: VaultPayload, incoming: VaultPayload): MergeResult {
  const map = new Map<string, VaultEntry>();
  for (const entry of local.entries) {
    map.set(entry.id, entry);
  }

  let addedCount = 0;
  let updatedCount = 0;
  let deletedCount = 0;

  for (const remote of incoming.entries) {
    const existing = map.get(remote.id);
    if (!existing) {
      map.set(remote.id, remote);
      if (!remote.deletedAt) addedCount++;
      continue;
    }

    if (remote.updatedAt > existing.updatedAt) {
      // Preserve any backup-code used markers across merges if timestamps are close
      const mergedBackupCodes = remote.backupCodes?.length
        ? remote.backupCodes.map((rc) => {
            const localMatch = existing.backupCodes?.find((lc) => lc.code === rc.code);
            if (localMatch?.used && !rc.used) {
              return { ...rc, used: true, usedAt: localMatch.usedAt };
            }
            return rc;
          })
        : existing.backupCodes ?? [];

      map.set(remote.id, {
        ...remote,
        backupCodes: mergedBackupCodes,
      });

      if (remote.deletedAt && !existing.deletedAt) deletedCount++;
      else updatedCount++;
    }
  }

  const folderSet = new Set<string>([...local.folders, ...incoming.folders]);
  for (const entry of map.values()) {
    if (entry.folder && !entry.deletedAt) folderSet.add(entry.folder);
  }

  const deviceMap = new Map<string, TrustedDevice>();
  for (const d of local.trustedDevices) deviceMap.set(d.deviceId, d);
  for (const d of incoming.trustedDevices) {
    if (d.deviceId === local.deviceId) continue;
    const prev = deviceMap.get(d.deviceId);
    if (!prev || (d.lastSyncedAt ?? 0) > (prev.lastSyncedAt ?? 0)) {
      deviceMap.set(d.deviceId, d);
    }
  }

  const mergedPayload: VaultPayload = {
    ...local,
    folders: Array.from(folderSet),
    entries: Array.from(map.values()).sort((a, b) => b.updatedAt - a.updatedAt),
    trustedDevices: Array.from(deviceMap.values()),
  };

  return { mergedPayload, addedCount, updatedCount, deletedCount };
}

export function downloadJsonFile(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function parseEncryptedVaultBackup(rawText: string): VaultEnvelope {
  const parsed = JSON.parse(rawText) as VaultEnvelope;
  if (
    parsed?.format !== 'sub-vault-v1' ||
    !parsed.salt ||
    !parsed.iv ||
    !parsed.ciphertext ||
    !parsed.wrappedByPassphrase ||
    !parsed.wrappedByRecovery
  ) {
    throw new Error('This file is not a valid Sub Vault encrypted backup (.subvault).');
  }
  return parsed;
}
