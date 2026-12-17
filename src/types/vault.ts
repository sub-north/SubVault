export interface BackupCodeItem {
  id: string;
  code: string;
  used: boolean;
  usedAt?: number;
}

export interface TotpConfig {
  secret: string;
  issuer?: string;
  label?: string;
  algorithm: 'SHA-1' | 'SHA-256' | 'SHA-512';
  digits: 6 | 8;
  period: number;
}

export interface VaultEntry {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  folder: string;
  notes: string;
  totp?: TotpConfig;
  backupCodes: BackupCodeItem[];
  favorite: boolean;
  createdAt: number;
  updatedAt: number;
  deletedAt?: number;
}

export interface TrustedDevice {
  deviceId: string;
  name: string;
  publicKeyJwk: JsonWebKey;
  fingerprint: string;
  pairedAt: number;
  lastSyncedAt?: number;
}

export interface VaultPayload {
  schemaVersion: 1;
  vaultId: string;
  deviceId: string;
  deviceName: string;
  folders: string[];
  entries: VaultEntry[];
  trustedDevices: TrustedDevice[];
  lastBackupAt?: number;
  changesSinceBackup?: number;
  lastCheckInAt?: number;
  checkInIntervalDays: number;
  autoLockMinutes: number;
}

export interface WrappedKeyRecord {
  iv: string;
  ciphertext: string;
}

export interface BiometricVaultConfig {
  credentialId: string;
  mode: 'prf' | 'device-bound';
  prfSalt?: string;
  wrappedKey: WrappedKeyRecord;
  enrolledAt: number;
}

export interface VaultEnvelope {
  format: 'sub-vault-v1';
  vaultId: string;
  salt: string;
  kdfIterations: number;
  iv: string;
  ciphertext: string;
  wrappedByPassphrase: WrappedKeyRecord;
  wrappedByRecovery: WrappedKeyRecord;
  biometricConfig?: BiometricVaultConfig;
  memoryHint?: string;
  updatedAt: number;
}

export const DEFAULT_FOLDERS = [
  'Personal',
  'Banking',
  'Work',
  'Social',
  'Shopping',
  'Gaming',
  'Home Network',
];
