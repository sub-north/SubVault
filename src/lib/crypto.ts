import type { VaultEnvelope, VaultPayload, WrappedKeyRecord } from '../types/vault';

export const KDF_ITERATIONS = 600_000;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function toBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function fromBase64(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function generateId(): string {
  if (typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = randomBytes(16);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

// Crockford-like readable 32-char base32 alphabet (no 0/O, 1/I ambiguity)
const RECOVERY_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

export function generateRecoveryKey(): string {
  const raw = randomBytes(20); // 160 bits -> 32 base32 chars
  let out = '';
  let bits = 0;
  let value = 0;
  for (const byte of raw) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += RECOVERY_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  const groups = out.match(/.{1,4}/g) ?? [out];
  return `SVRK-${groups.join('-')}`;
}

export function normalizeRecoveryKey(input: string): string {
  return input.trim().toUpperCase().replace(/^SVRK-?/, '').replace(/[^23456789ABCDEFGHJKLMNPQRSTUVWXYZ]/g, '');
}

export function isValidRecoveryKeyFormat(input: string): boolean {
  const clean = normalizeRecoveryKey(input);
  return clean.length === 32;
}

export async function deriveWrappingKeyFromPassphrase(
  passphrase: string,
  saltBase64: string,
  iterations = KDF_ITERATIONS
): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(fromBase64(saltBase64)),
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function deriveWrappingKeyFromRecovery(
  recoveryKey: string,
  saltBase64: string
): Promise<CryptoKey> {
  const normalized = normalizeRecoveryKey(recoveryKey);
  if (normalized.length < 24) {
    throw new Error('Recovery key format is incomplete.');
  }
  return deriveWrappingKeyFromPassphrase(`RECOVERY:${normalized}`, saltBase64, 300_000);
}

export async function generateVaultKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
    'encrypt',
    'decrypt',
  ]);
}

export async function wrapVaultKey(
  vaultKey: CryptoKey,
  wrappingKey: CryptoKey
): Promise<WrappedKeyRecord> {
  const rawVaultKey = new Uint8Array(await crypto.subtle.exportKey('raw', vaultKey));
  const iv = randomBytes(12);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    wrappingKey,
    toArrayBuffer(rawVaultKey)
  );
  rawVaultKey.fill(0);
  return {
    iv: toBase64(iv),
    ciphertext: toBase64(new Uint8Array(encrypted)),
  };
}

export async function unwrapVaultKey(
  record: WrappedKeyRecord,
  wrappingKey: CryptoKey
): Promise<CryptoKey> {
  const rawVaultKey = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(fromBase64(record.iv)) },
    wrappingKey,
    toArrayBuffer(fromBase64(record.ciphertext))
  );
  return crypto.subtle.importKey(
    'raw',
    rawVaultKey,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function encryptPayload(
  payload: VaultPayload,
  vaultKey: CryptoKey
): Promise<{ iv: string; ciphertext: string }> {
  const iv = randomBytes(12);
  const encoded = textEncoder.encode(JSON.stringify(payload));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    vaultKey,
    toArrayBuffer(encoded)
  );
  return {
    iv: toBase64(iv),
    ciphertext: toBase64(new Uint8Array(encrypted)),
  };
}

export async function decryptPayload(
  ivBase64: string,
  ciphertextBase64: string,
  vaultKey: CryptoKey
): Promise<VaultPayload> {
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(fromBase64(ivBase64)) },
    vaultKey,
    toArrayBuffer(fromBase64(ciphertextBase64))
  );
  return JSON.parse(textDecoder.decode(decrypted)) as VaultPayload;
}

export async function createNewVaultEnvelope(
  payload: VaultPayload,
  passphrase: string,
  recoveryKey: string,
  memoryHint?: string
): Promise<{ envelope: VaultEnvelope; vaultKey: CryptoKey }> {
  const salt = toBase64(randomBytes(16));
  const vaultKey = await generateVaultKey();
  const passphraseKey = await deriveWrappingKeyFromPassphrase(passphrase, salt, KDF_ITERATIONS);
  const recoveryWrapKey = await deriveWrappingKeyFromRecovery(recoveryKey, salt);

  const [wrappedByPassphrase, wrappedByRecovery, encrypted] = await Promise.all([
    wrapVaultKey(vaultKey, passphraseKey),
    wrapVaultKey(vaultKey, recoveryWrapKey),
    encryptPayload(payload, vaultKey),
  ]);

  const envelope: VaultEnvelope = {
    format: 'sub-vault-v1',
    vaultId: payload.vaultId,
    salt,
    kdfIterations: KDF_ITERATIONS,
    iv: encrypted.iv,
    ciphertext: encrypted.ciphertext,
    wrappedByPassphrase,
    wrappedByRecovery,
    memoryHint: memoryHint?.trim() || undefined,
    updatedAt: Date.now(),
  };

  return { envelope, vaultKey };
}

const DICEWARE_WORDS = [
  'anchor', 'apricot', 'badger', 'bakery', 'bamboo', 'beacon', 'bicycle', 'blanket',
  'boulder', 'breeze', 'bridge', 'cactus', 'camera', 'candle', 'canyon', 'carpet',
  'carrot', 'castle', 'cedar', 'cinnamon', 'compass', 'copper', 'coral', 'cotton',
  'cricket', 'crystal', 'daisy', 'dolphin', 'dragon', 'drizzle', 'emerald', 'engine',
  'falcon', 'feather', 'ferry', 'fiddle', 'flannel', 'forest', 'fossil', 'fountain',
  'garden', 'garlic', 'glacier', 'granite', 'gravel', 'harbor', 'harvest', 'helmet',
  'horizon', 'island', 'jacket', 'jasper', 'kettle', 'kitten', 'ladder', 'lagoon',
  'lantern', 'lemon', 'library', 'lizard', 'locket', 'magnet', 'mango', 'marble',
  'meadow', 'melon', 'mitten', 'monkey', 'morning', 'muffin', 'napkin', 'nectar',
  'noodle', 'nutmeg', 'oasis', 'octave', 'olive', 'orange', 'orchid', 'otter',
  'paddle', 'pancake', 'panther', 'paper', 'pebble', 'pelican', 'pepper', 'picnic',
  'pillow', 'planet', 'pocket', 'pollen', 'pretzel', 'pumpkin', 'puzzle', 'quartz',
  'rabbit', 'radish', 'rainbow', 'raisin', 'raptor', 'ribbon', 'ripple', 'river',
  'rocket', 'rooster', 'saffron', 'salmon', 'sandal', 'sapphire', 'satchel', 'scarlet',
  'scooter', 'seagull', 'shadow', 'shelter', 'shimmer', 'silver', 'sketch', 'skylark',
  'snowdrop', 'socket', 'sparrow', 'spinach', 'spiral', 'sprocket', 'squirrel', 'starlight',
  'station', 'stitch', 'stormy', 'summit', 'sunbeam', 'sweater', 'tadpole', 'tangerine',
  'teacup', 'temple', 'thimble', 'thistle', 'thunder', 'ticket', 'timber', 'toaster',
  'tomato', 'tractor', 'treasure', 'tricycle', 'trumpet', 'tulip', 'turtle', 'umbrella',
  'unicorn', 'valley', 'velvet', 'village', 'violet', 'violin', 'volcano', 'waffle',
  'walnut', 'walrus', 'waterfall', 'whistle', 'willow', 'window', 'winter', 'wombat',
];

function randomInt(max: number): number {
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let val = 0;
  do {
    crypto.getRandomValues(buf);
    val = buf[0];
  } while (val >= limit);
  return val % max;
}

// 168 distinct words, nine independent samples with replacement: >66 bits before the suffix.
export function generateMemorablePassphrase(): string {
  const wordCount = 9;
  const chosen: string[] = [];
  for (let i = 0; i < wordCount; i++) {
    const word = DICEWARE_WORDS[randomInt(DICEWARE_WORDS.length)];
    chosen.push(i === 0 ? word.charAt(0).toUpperCase() + word.slice(1) : word);
  }
  const num = randomInt(90) + 10;
  return `${chosen.join('-')}-${num}`;
}

export function generateRandomPassword(options?: {
  length?: number;
  uppercase?: boolean;
  lowercase?: boolean;
  numbers?: boolean;
  symbols?: boolean;
}): string {
  const length = options?.length ?? 20;
  const sets: string[] = [];
  if (options?.uppercase !== false) sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');
  if (options?.lowercase !== false) sets.push('abcdefghijkmnopqrstuvwxyz');
  if (options?.numbers !== false) sets.push('23456789');
  if (options?.symbols !== false) sets.push('!@#$%^&*-_+=');
  if (sets.length === 0) sets.push('abcdefghijkmnopqrstuvwxyz23456789');

  const all = sets.join('');
  const chars: string[] = [];
  for (const s of sets) {
    chars.push(s[randomInt(s.length)]);
  }
  while (chars.length < length) {
    chars.push(all[randomInt(all.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

// Length alone cannot establish how unpredictable a user-chosen phrase is.
export function evaluatePassphraseStrength(pw: string) {
  return {
    label: Array.from(pw).length + ' characters',
    feedback: 'Use a unique, unpredictable phrase.',
  };
}

export function formatPassphraseCheckWarning(): string {
  // Helper unused placeholder avoided; kept clean
  return RECOVERY_ALPHABET;
}
