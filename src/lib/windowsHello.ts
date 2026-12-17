import { fromBase64, randomBytes, toBase64, unwrapVaultKey, wrapVaultKey } from './crypto';
import type { WrappedKeyRecord } from '../types/vault';

const RP = 'vault.subvault-dev.invalid';
const ORIGIN = 'https://' + RP;
const PASS = 'Use your Master Passphrase instead.';
export type WindowsHelloRecord = {
  version: 1;
  credentialId: string;
  salt: string;
  wrappedKey: WrappedKeyRecord;
};

export function isWindowsNativeVault(): boolean {
  return typeof window !== 'undefined' && window.location.origin === ORIGIN && !!(window as Window & { chrome?: { webview?: object } }).chrome?.webview;
}

export function isWindowsHelloDisposable(): boolean {
  return isWindowsNativeVault() &&
    (window as Window & { __subVaultHelloDisposable?: boolean }).__subVaultHelloDisposable === true;
}

export async function windowsHelloPlatformAvailable(): Promise<boolean> {
  if (!isWindowsHelloDisposable() || (typeof PublicKeyCredential === 'undefined' || typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable !== 'function')) return false;
  try { return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(); }
  catch { return false; }
}

const ab = (bytes: Uint8Array) => Uint8Array.from(bytes).buffer;
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);
const bytes = (a: unknown): Uint8Array<ArrayBuffer> | undefined => a instanceof ArrayBuffer ? new Uint8Array(a) : undefined;
const fail = (why: string) => new Error(why + ' ' + PASS);
type Prf = { prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } } };
const extension = (c: PublicKeyCredential) => c.getClientExtensionResults() as Prf;

async function derive(secret: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({
    name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32),
    info: new TextEncoder().encode('sub-vault-windows-hello-wrap-v1'),
  }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function verifiedResult(credentialId: Uint8Array, salt: Uint8Array, provider: CredentialsContainer): Promise<Uint8Array<ArrayBuffer>> {
  if (!credentialId.length || credentialId.length > 1024 || salt.length !== 32) throw fail('This quick-unlock record is invalid.');
  const result = await provider.get({publicKey:{
    challenge: ab(randomBytes(32)), rpId: RP, timeout: 60_000,
    allowCredentials:[{type:'public-key',id:ab(credentialId),transports:['internal']}],
    userVerification:'required',
    extensions: { prf: { eval: { first: ab(salt) } } } as AuthenticationExtensionsClientInputs,
  }}) as PublicKeyCredential | null;
  if (!result || result.type !== 'public-key' || result.authenticatorAttachment !== 'platform') throw fail('A verified Windows platform credential did not respond.');
  const returnedId = bytes(result.rawId);
  const authData = bytes((result.response as AuthenticatorAssertionResponse)?.authenticatorData);
  const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(RP)));
  if (!returnedId || !eq(returnedId,credentialId) || !authData || authData.length<37 || !eq(authData.subarray(0,32),rpHash)) throw fail('The authenticator returned a different credential or app.');
  // UP and UV required; reject both backup-eligible and backed-up (syncable) credentials.
  const flags=authData[32];
  if ((flags & 0x05)!==0x05 || (flags & 0x18)!==0) throw fail('Windows Hello must verify you using a local, non-syncing credential.');
  const prf = bytes(extension(result).prf?.results?.first);
  if (!prf || prf.length!==32) throw fail('This Windows Hello credential does not provide a secure unlock key.');
  return Uint8Array.from(prf);
}

export async function enrollWindowsHello(vaultKey: CryptoKey, _label: string, provider: CredentialsContainer = navigator.credentials): Promise<WindowsHelloRecord> {
  const salt = randomBytes(32);
  const credential = await provider.create({publicKey:{
    challenge: ab(randomBytes(32)), rp:{id:RP,name:'Sub Vault'},
    user:{id:ab(randomBytes(32)),name:'Sub Vault local unlock',displayName:'Sub Vault local unlock'},
    pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],
    authenticatorSelection:{authenticatorAttachment:'platform',userVerification:'required',residentKey:'discouraged'},
    attestation:'none',timeout:60_000,
    extensions:{prf:{eval:{first:ab(salt)}}} as AuthenticationExtensionsClientInputs,
  }}) as PublicKeyCredential | null;
  const id = credential && bytes(credential.rawId);
  if (!credential || credential.type!=='public-key' || credential.authenticatorAttachment!=='platform' || !id || extension(credential).prf?.enabled!==true) throw fail('This device did not create a Windows Hello credential with secure unlock support.');
  const first = await verifiedResult(id,salt,provider);
  try {
    const enrollmentResult=bytes(extension(credential).prf?.results?.first);
    const second = enrollmentResult ? Uint8Array.from(enrollmentResult) : await verifiedResult(id,salt,provider);
    try { if(!eq(first,second))throw fail('The Windows Hello unlock key did not match when checked.'); }
    finally { second.fill(0); }
    return {version:1,credentialId:toBase64(id),salt:toBase64(salt),wrappedKey:await wrapVaultKey(vaultKey,await derive(first))};
  } finally {first.fill(0);}
}

export async function unlockWindowsHello(config: WindowsHelloRecord, provider: CredentialsContainer = navigator.credentials): Promise<CryptoKey> {
  if(config.version!==1)throw fail('This quick-unlock record version is unsupported.');
  const secret=await verifiedResult(fromBase64(config.credentialId),fromBase64(config.salt),provider);
  try { return await unwrapVaultKey(config.wrappedKey,await derive(secret)); }
  finally {secret.fill(0);}
}
