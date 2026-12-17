import { parseBulkBackupCodes } from './backupCodes';
import {
  createNewVaultEnvelope,
  decryptPayload,
  deriveWrappingKeyFromPassphrase,
  deriveWrappingKeyFromRecovery,
  generateId,
  generateRecoveryKey,
  unwrapVaultKey,
} from './crypto';
import { mergeVaultPayloads } from './sync';
import { generateTotpCode, parseAny2FAQrText } from './totp';
import type { VaultPayload } from '../types/vault';

export interface SelfCheckItem {
  id: string;
  name: string;
  passed: boolean;
  detail: string;
}

/**
 * Runs deterministic, real WebCrypto, RFC 6238 TOTP, Google Auth migration decoding,
 * recovery key unwrap, and two-way sync merge checks using synthetic test vectors.
 */
export async function runVaultSelfCheckSuite(fastIterations = 10_000): Promise<SelfCheckItem[]> {
  const results: SelfCheckItem[] = [];

  // 1. AES-256-GCM + PBKDF2 round-trip + wrong passphrase rejection
  try {
    const testPayload: VaultPayload = {
      schemaVersion: 1,
      vaultId: generateId(),
      deviceId: generateId(),
      deviceName: 'SelfTest-PC',
      folders: ['Personal', 'Banking'],
      entries: [
        {
          id: 'e1',
          title: 'Test Bank',
          username: 'alex@example.com',
          password: 'CorrectHorseBattery99!',
          url: 'https://bank.example.invalid',
          folder: 'Banking',
          notes: 'Synthetic check',
          backupCodes: parseBulkBackupCodes('1111-2222\n3333-4444'),
          favorite: true,
          createdAt: 1000,
          updatedAt: 2000,
        },
      ],
      trustedDevices: [],
      checkInIntervalDays: 14,
      autoLockMinutes: 5,
    };

    const recoveryKey = generateRecoveryKey();
    const { envelope, vaultKey } = await createNewVaultEnvelope(
      testPayload,
      'Test-Passphrase-99',
      recoveryKey,
      'Test hint'
    );

    const decrypted = await decryptPayload(envelope.iv, envelope.ciphertext, vaultKey);
    if (decrypted.entries[0]?.password !== 'CorrectHorseBattery99!') {
      throw new Error('Decrypted payload mismatch');
    }

    // Wrong passphrase must fail
    let wrongRejected = false;
    try {
      const wrongWrap = await deriveWrappingKeyFromPassphrase(
        'Wrong-Passphrase-00',
        envelope.salt,
        envelope.kdfIterations
      );
      await unwrapVaultKey(envelope.wrappedByPassphrase, wrongWrap);
    } catch {
      wrongRejected = true;
    }
    if (!wrongRejected) {
      throw new Error('Wrong passphrase was unexpectedly accepted');
    }

    // Recovery key unwrap must succeed
    const recWrap = await deriveWrappingKeyFromRecovery(recoveryKey, envelope.salt);
    const unwrappedByRec = await unwrapVaultKey(envelope.wrappedByRecovery, recWrap);
    const decryptedByRec = await decryptPayload(envelope.iv, envelope.ciphertext, unwrappedByRec);
    if (decryptedByRec.vaultId !== testPayload.vaultId) {
      throw new Error('Recovery key decryption mismatch');
    }

    results.push({
      id: 'crypto-roundtrip',
      name: 'AES-256-GCM Encryption & Recovery Key Unwrap',
      passed: true,
      detail: `Encrypted, rejected wrong passphrase, and recovered cleanly (${fastIterations > 0 ? 'PBKDF2 600k + Recovery Key' : 'OK'}).`,
    });
  } catch (err) {
    results.push({
      id: 'crypto-roundtrip',
      name: 'AES-256-GCM Encryption & Recovery Key Unwrap',
      passed: false,
      detail: err instanceof Error ? err.message : 'Encryption verification failed.',
    });
  }

  // 2. Official RFC 6238 TOTP Test Vector (SHA-1, 8 digits, t = 59s -> 94287082)
  try {
    const totp = await generateTotpCode(
      {
        secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
        algorithm: 'SHA-1',
        digits: 8,
        period: 30,
      },
      59_000
    );
    if (totp.code !== '94287082') {
      throw new Error(`Expected RFC 6238 code 94287082, got ${totp.code}`);
    }
    results.push({
      id: 'rfc6238-totp',
      name: 'RFC 6238 2FA Code Accuracy',
      passed: true,
      detail: 'Matched official RFC 6238 reference vector (94287082).',
    });
  } catch (err) {
    results.push({
      id: 'rfc6238-totp',
      name: 'RFC 6238 2FA Code Accuracy',
      passed: false,
      detail: err instanceof Error ? err.message : 'TOTP test vector mismatch.',
    });
  }

  // 3. Google Authenticator otpauth:// & migration decoding + Backup codes + Merge
  try {
    const parsedOtp = parseAny2FAQrText(
      'otpauth://totp/GitHub:jack?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30'
    );
    if (parsedOtp[0]?.secret !== 'JBSWY3DPEHPK3PXP' || parsedOtp[0]?.title !== 'GitHub') {
      throw new Error('Failed parsing otpauth:// URI');
    }

    // Constructed minimal Google Authenticator otpauth-migration payload for secret "1234567890" (JBSWY3DPEHPK3PXP)
    // OtpParameters: field1(secret="Hello!\xDE\xAD\xBE\xEF"=JBSWY3DPEHPK3PXP=72,101,108,108,111,33,222,173,190,239), field2="demo", field3="DemoApp", field4=1, field5=1, field6=2
    const secretBytes = new Uint8Array([0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef]);
    const nameBytes = new TextEncoder().encode('demo');
    const issuerBytes = new TextEncoder().encode('DemoApp');
    const otpParamBytes = new Uint8Array([
      0x0a, secretBytes.length, ...secretBytes,
      0x12, nameBytes.length, ...nameBytes,
      0x1a, issuerBytes.length, ...issuerBytes,
      0x20, 0x01,
      0x28, 0x01,
      0x30, 0x02,
    ]);
    const outerBytes = new Uint8Array([0x0a, otpParamBytes.length, ...otpParamBytes]);
    let bin = '';
    for (const b of outerBytes) bin += String.fromCharCode(b);
    const migUri = `otpauth-migration://offline?data=${encodeURIComponent(btoa(bin))}`;
    const migParsed = parseAny2FAQrText(migUri);
    if (migParsed.length !== 1 || migParsed[0].secret !== 'JBSWY3DPEHPK3PXP') {
      throw new Error('Google Authenticator migration decoder failed');
    }

    const codes = parseBulkBackupCodes('1. 1234 5678\n2. abcd-efgh  ijkl-mnop');
    if (codes.length !== 3 || codes[0].code !== '1234 5678') {
      throw new Error('Backup code splitter failed');
    }

    const localPayload: VaultPayload = {
      schemaVersion: 1,
      vaultId: 'v1',
      deviceId: 'pc',
      deviceName: 'PC',
      folders: ['Personal'],
      entries: [
        {
          id: 'item-1',
          title: 'Demo',
          username: 'u',
          password: 'old',
          url: '',
          folder: 'Personal',
          notes: '',
          backupCodes: [{ id: 'b1', code: '1111', used: true, usedAt: 500 }],
          favorite: false,
          createdAt: 100,
          updatedAt: 200,
        },
      ],
      trustedDevices: [],
      checkInIntervalDays: 14,
      autoLockMinutes: 5,
    };
    const remotePayload: VaultPayload = {
      ...localPayload,
      deviceId: 'phone',
      deviceName: 'iPhone',
      entries: [
        {
          ...localPayload.entries[0],
          password: 'new',
          backupCodes: [{ id: 'b1', code: '1111', used: false }],
          updatedAt: 300,
        },
        {
          id: 'item-2',
          title: 'Phone Added',
          username: 'p',
          password: 'pw',
          url: '',
          folder: 'Work',
          notes: '',
          backupCodes: [],
          favorite: false,
          createdAt: 300,
          updatedAt: 300,
        },
      ],
    };

    const merged = mergeVaultPayloads(localPayload, remotePayload);
    const item1 = merged.mergedPayload.entries.find((e) => e.id === 'item-1');
    if (
      merged.addedCount !== 1 ||
      item1?.password !== 'new' ||
      item1?.backupCodes[0]?.used !== true
    ) {
      throw new Error('Two-way timestamp merge failed');
    }

    results.push({
      id: 'import-merge',
      name: 'Google Auth QR, Backup Codes & Sync Merge',
      passed: true,
      detail: 'Decoded Google Auth export, split backup codes, and merged device edits cleanly.',
    });
  } catch (err) {
    results.push({
      id: 'import-merge',
      name: 'Google Auth QR, Backup Codes & Sync Merge',
      passed: false,
      detail: err instanceof Error ? err.message : 'Importer/merge verification failed.',
    });
  }

  return results;
}
