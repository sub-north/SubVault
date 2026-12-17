import type { BiometricVaultConfig } from '../types/vault';
import { fromBase64, randomBytes, toBase64, unwrapVaultKey, wrapVaultKey } from './crypto';
import { loadBiometricLocalWrappingKey, saveBiometricLocalWrappingKey } from './storage';

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function isWebAuthnAvailable(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator.credentials?.create === 'function'
  );
}

async function deriveKeyFromPrfOutput(prfBytes: ArrayBuffer): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey('raw', prfBytes, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(16),
      info: new TextEncoder().encode('sub-vault-biometric-prf-v1'),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function enrollBiometricUnlock(
  vaultKey: CryptoKey,
  deviceLabel: string
): Promise<BiometricVaultConfig> {
  if (!isWebAuthnAvailable()) {
    throw new Error('Biometric passkeys are not supported in this browser.');
  }

  const challenge = randomBytes(32);
  const userId = randomBytes(16);
  const prfSalt = randomBytes(32);

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: toArrayBuffer(challenge),
      rp: {
        name: 'Sub Vault (Local)',
      },
      user: {
        id: toArrayBuffer(userId),
        name: deviceLabel || 'Local Vault Owner',
        displayName: deviceLabel || 'Local Vault Owner',
      },
      pubKeyCredParams: [
        { alg: -7, type: 'public-key' },
        { alg: -257, type: 'public-key' },
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        userVerification: 'required',
        residentKey: 'preferred',
      },
      timeout: 60_000,
      extensions: {
        // Request WebAuthn PRF extension where supported
        prf: {
          eval: {
            first: toArrayBuffer(prfSalt),
          },
        },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error('Biometric setup was cancelled.');
  }

  const credentialId = toBase64(new Uint8Array(credential.rawId));
  const extResults = credential.getClientExtensionResults() as {
    prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } };
  };

  if (extResults?.prf?.results?.first) {
    const wrappingKey = await deriveKeyFromPrfOutput(extResults.prf.results.first);
    const wrappedKey = await wrapVaultKey(vaultKey, wrappingKey);
    return {
      credentialId,
      mode: 'prf',
      prfSalt: toBase64(prfSalt),
      wrappedKey,
      enrolledAt: Date.now(),
    };
  }

  // Fallback for iOS Safari / browsers without PRF eval on create:
  // Generate a non-extractable AES-GCM CryptoKey stored inside local IndexedDB,
  // gated behind mandatory WebAuthn platform userVerification assertion.
  const deviceBoundKey = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  await saveBiometricLocalWrappingKey(deviceBoundKey);
  const wrappedKey = await wrapVaultKey(vaultKey, deviceBoundKey);

  return {
    credentialId,
    mode: 'device-bound',
    wrappedKey,
    enrolledAt: Date.now(),
  };
}

export async function unlockWithBiometrics(config: BiometricVaultConfig): Promise<CryptoKey> {
  if (!isWebAuthnAvailable()) {
    throw new Error('Biometrics are unavailable in this browser. Unlock with your Master Passphrase.');
  }

  const challenge = randomBytes(32);
  const credIdBytes = fromBase64(config.credentialId);

  const extensions: AuthenticationExtensionsClientInputs =
    config.mode === 'prf' && config.prfSalt
      ? ({
          prf: {
            eval: {
              first: toArrayBuffer(fromBase64(config.prfSalt)),
            },
          },
        } as AuthenticationExtensionsClientInputs)
      : {};

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: toArrayBuffer(challenge),
      allowCredentials: [
        {
          id: toArrayBuffer(credIdBytes),
          type: 'public-key',
          transports: ['internal'],
        },
      ],
      userVerification: 'required',
      timeout: 60_000,
      extensions,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error('Biometric verification cancelled.');
  }

  if (config.mode === 'prf') {
    const ext = assertion.getClientExtensionResults() as {
      prf?: { results?: { first?: ArrayBuffer } };
    };
    const prfBytes = ext?.prf?.results?.first;
    if (!prfBytes) {
      throw new Error('Hardware PRF key did not return. Unlock with your Master Passphrase.');
    }
    const wrappingKey = await deriveKeyFromPrfOutput(prfBytes);
    return unwrapVaultKey(config.wrappedKey, wrappingKey);
  }

  const deviceBoundKey = await loadBiometricLocalWrappingKey();
  if (!deviceBoundKey) {
    throw new Error('Local biometric key missing on this device. Unlock with your Master Passphrase.');
  }
  return unwrapVaultKey(config.wrappedKey, deviceBoundKey);
}
