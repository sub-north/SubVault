import { decryptPayload, deriveWrappingKeyFromPassphrase, unwrapVaultKey } from './crypto';
import { deleteBiometricLocalWrappingKey, loadBiometricLocalWrappingKey, loadVaultEnvelope } from './storage';
import type { VaultEnvelope } from '../types/vault';

type Store = {
  getKey: () => Promise<CryptoKey | undefined>;
  getCurrentVault: () => Promise<VaultEnvelope | undefined>;
  deleteKey: () => Promise<void>;
};
const defaults: Store = {getKey:loadBiometricLocalWrappingKey,getCurrentVault:loadVaultEnvelope,deleteKey:deleteBiometricLocalWrappingKey};
type LegacyState='clear'|'legacy'|'unassigned';

export async function inspectLegacyWindowsUnlock(envelope: VaultEnvelope, store: Store=defaults): Promise<LegacyState> {
  const local=await store.getKey();
  if(!local)return 'clear';
  return envelope.biometricConfig?.mode==='device-bound' ? 'legacy' : 'unassigned';
}

export async function requireNoLegacyWindowsUnlock(envelope: VaultEnvelope, store: Store=defaults): Promise<void> {
  if(await inspectLegacyWindowsUnlock(envelope,store)!=='clear')throw new Error('Legacy local unlock must be resolved first.');
}

const sameWrap=(a:VaultEnvelope,b:VaultEnvelope) =>
  a.vaultId===b.vaultId &&
  a.salt===b.salt && a.kdfIterations===b.kdfIterations &&
  a.wrappedByPassphrase.iv===b.wrappedByPassphrase.iv &&
  a.wrappedByPassphrase.ciphertext===b.wrappedByPassphrase.ciphertext &&
  a.biometricConfig?.mode==='device-bound' && b.biometricConfig?.mode==='device-bound' &&
  a.biometricConfig.credentialId===b.biometricConfig.credentialId &&
  a.biometricConfig.wrappedKey.iv===b.biometricConfig.wrappedKey.iv &&
  a.biometricConfig.wrappedKey.ciphertext===b.biometricConfig.wrappedKey.ciphertext;

export async function revokeLegacyWindowsUnlock(envelope: VaultEnvelope, passphrase: string, store:Store=defaults): Promise<void> {
  if(!passphrase || envelope.biometricConfig?.mode!=='device-bound')throw new Error('Passphrase verification and a matching legacy unlock are required.');
  const current=await store.getCurrentVault();
  const local=await store.getKey();
  if(!current || !sameWrap(envelope,current) || !local)throw new Error('The active vault or legacy unlock record changed.');
  const passKey=await deriveWrappingKeyFromPassphrase(passphrase,current.salt,current.kdfIterations);
  const primary=await unwrapVaultKey(current.wrappedByPassphrase,passKey);
  const legacy=await unwrapVaultKey(current.biometricConfig!.wrappedKey,local);
  const [a,b]=await Promise.all([
    decryptPayload(current.iv,current.ciphertext,primary),
    decryptPayload(current.iv,current.ciphertext,legacy),
  ]);
  if(a.vaultId!==current.vaultId || b.vaultId!==current.vaultId)throw new Error('The legacy key does not open this vault.');
  const latest=await store.getCurrentVault();
  if(!latest || !sameWrap(current,latest))throw new Error('The active vault changed before legacy removal.');
  // The old format had one local-only key. Proven scope above; leave all portable bytes unchanged.
  await store.deleteKey();
}
