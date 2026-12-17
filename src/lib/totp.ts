import type { TotpConfig } from '../types/vault';
import { fromBase64 } from './crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function cleanBase32Secret(input: string): string {
  return input.trim().toUpperCase().replace(/[\s\-=]+/g, '');
}

export function isValidBase32Secret(input: string): boolean {
  const cleaned = cleanBase32Secret(input);
  return cleaned.length >= 8 && /^[A-Z2-7]+$/.test(cleaned);
}

export function base32Decode(secret: string): Uint8Array {
  const cleaned = cleanBase32Secret(secret);
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) {
      throw new Error('Invalid Base32 character in 2FA secret.');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(bytes);
}

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export async function generateTotpCode(
  config: TotpConfig,
  nowMs = Date.now()
): Promise<{ code: string; formatted: string; remaining: number; period: number; progress: number }> {
  const period = config.period || 30;
  const digits = config.digits || 6;
  const epochSeconds = Math.floor(nowMs / 1000);
  const counter = Math.floor(epochSeconds / period);
  const elapsed = epochSeconds % period;
  const remaining = period - elapsed;
  const progress = remaining / period;

  const counterBytes = new Uint8Array(8);
  const view = new DataView(counterBytes.buffer);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);

  const keyBytes = base32Decode(config.secret);
  const keyCopy = new Uint8Array(keyBytes.byteLength);
  keyCopy.set(keyBytes);

  const hmacKey = await crypto.subtle.importKey(
    'raw',
    keyCopy.buffer,
    { name: 'HMAC', hash: config.algorithm || 'SHA-1' },
    false,
    ['sign']
  );
  const signature = new Uint8Array(
    await crypto.subtle.sign('HMAC', hmacKey, counterBytes.buffer)
  );

  const offset = signature[signature.length - 1] & 0x0f;
  const binary =
    ((signature[offset] & 0x7f) << 24) |
    ((signature[offset + 1] & 0xff) << 16) |
    ((signature[offset + 2] & 0xff) << 8) |
    (signature[offset + 3] & 0xff);

  const mod = Math.pow(10, digits);
  const code = String(binary % mod).padStart(digits, '0');
  const formatted =
    digits === 6
      ? `${code.slice(0, 3)} ${code.slice(3)}`
      : `${code.slice(0, 4)} ${code.slice(4)}`;

  return { code, formatted, remaining, period, progress };
}

export function parseOtpAuthUri(uriString: string): TotpConfig & { title: string; username: string } {
  const trimmed = uriString.trim();
  const url = new URL(trimmed);
  if (url.protocol !== 'otpauth:') {
    throw new Error('Not a valid otpauth:// 2FA link.');
  }
  const type = url.host.toLowerCase();
  if (type !== 'totp') {
    throw new Error('Only time-based (TOTP) 2FA accounts are supported.');
  }

  const rawLabel = decodeURIComponent(url.pathname.replace(/^\/+/, ''));
  let issuerFromLabel = '';
  let accountLabel = rawLabel;
  if (rawLabel.includes(':')) {
    const idx = rawLabel.indexOf(':');
    issuerFromLabel = rawLabel.slice(0, idx).trim();
    accountLabel = rawLabel.slice(idx + 1).trim();
  }

  const secret = cleanBase32Secret(url.searchParams.get('secret') || '');
  if (!isValidBase32Secret(secret)) {
    throw new Error('Missing or invalid Base32 secret in otpauth URI.');
  }

  const issuer = (url.searchParams.get('issuer') || issuerFromLabel || accountLabel || '2FA Account').trim();
  const rawAlgo = (url.searchParams.get('algorithm') || 'SHA1').toUpperCase();
  const algorithm: TotpConfig['algorithm'] =
    rawAlgo === 'SHA256' ? 'SHA-256' : rawAlgo === 'SHA512' ? 'SHA-512' : 'SHA-1';
  const digitsNum = Number(url.searchParams.get('digits') || '6');
  const digits: 6 | 8 = digitsNum === 8 ? 8 : 6;
  const periodNum = Number(url.searchParams.get('period') || '30');
  const period = Number.isFinite(periodNum) && periodNum > 0 ? periodNum : 30;

  return {
    title: issuer || accountLabel || 'Imported 2FA',
    username: accountLabel,
    secret,
    issuer,
    label: accountLabel,
    algorithm,
    digits,
    period,
  };
}

// Lightweight protobuf wire reader for Google Authenticator `otpauth-migration://offline?data=...`
function readVarint(buf: Uint8Array, offset: number): { value: number; next: number } {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result >>> 0, next: pos };
    }
    shift += 7;
    if (shift > 35) throw new Error('Invalid protobuf varint.');
  }
  throw new Error('Unexpected end of migration payload.');
}

function readLengthDelimited(buf: Uint8Array, offset: number): { data: Uint8Array; next: number } {
  const { value: len, next } = readVarint(buf, offset);
  const end = next + len;
  if (end > buf.length) throw new Error('Truncated migration field.');
  return { data: buf.subarray(next, end), next: end };
}

function parseOtpParameters(buf: Uint8Array): (TotpConfig & { title: string; username: string }) | null {
  let pos = 0;
  let secretBytes: Uint8Array | null = null;
  let name = '';
  let issuer = '';
  let algoEnum = 1;
  let digitsEnum = 1;
  let typeEnum = 2;
  const decoder = new TextDecoder();

  while (pos < buf.length) {
    const { value: tag, next } = readVarint(buf, pos);
    pos = next;
    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x07;

    if (wireType === 2) {
      const { data, next: after } = readLengthDelimited(buf, pos);
      pos = after;
      if (fieldNumber === 1) secretBytes = data;
      else if (fieldNumber === 2) name = decoder.decode(data);
      else if (fieldNumber === 3) issuer = decoder.decode(data);
    } else if (wireType === 0) {
      const { value, next: after } = readVarint(buf, pos);
      pos = after;
      if (fieldNumber === 4) algoEnum = value;
      else if (fieldNumber === 5) digitsEnum = value;
      else if (fieldNumber === 6) typeEnum = value;
    } else if (wireType === 5) {
      pos += 4;
    } else if (wireType === 1) {
      pos += 8;
    } else {
      throw new Error('Unsupported protobuf wire type in migration QR.');
    }
  }

  // Only TOTP (typeEnum === 2 or unspecified 0)
  if (!secretBytes || secretBytes.length === 0 || typeEnum === 1) {
    return null;
  }

  const secret = base32Encode(secretBytes);
  const algorithm: TotpConfig['algorithm'] =
    algoEnum === 2 ? 'SHA-256' : algoEnum === 3 ? 'SHA-512' : 'SHA-1';
  const digits: 6 | 8 = digitsEnum === 2 ? 8 : 6;

  let cleanIssuer = issuer.trim();
  let cleanUser = name.trim();
  if (!cleanIssuer && cleanUser.includes(':')) {
    const idx = cleanUser.indexOf(':');
    cleanIssuer = cleanUser.slice(0, idx).trim();
    cleanUser = cleanUser.slice(idx + 1).trim();
  }

  return {
    title: cleanIssuer || cleanUser || 'Google Auth Account',
    username: cleanUser,
    secret,
    issuer: cleanIssuer || cleanUser,
    label: cleanUser,
    algorithm,
    digits,
    period: 30,
  };
}

export function decodeGoogleAuthMigrationUri(
  uriString: string
): Array<TotpConfig & { title: string; username: string }> {
  const url = new URL(uriString.trim());
  if (url.protocol !== 'otpauth-migration:') {
    throw new Error('Not a Google Authenticator migration QR code.');
  }
  const rawData = url.searchParams.get('data');
  if (!rawData) {
    throw new Error('Missing data payload in Google Authenticator QR code.');
  }
  const normalizedB64 = rawData.replace(/ /g, '+').replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalizedB64 + '='.repeat((4 - (normalizedB64.length % 4)) % 4);
  const bytes = fromBase64(padded);

  const accounts: Array<TotpConfig & { title: string; username: string }> = [];
  let pos = 0;
  while (pos < bytes.length) {
    const { value: tag, next } = readVarint(bytes, pos);
    pos = next;
    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x07;
    if (wireType === 2) {
      const { data, next: after } = readLengthDelimited(bytes, pos);
      pos = after;
      if (fieldNumber === 1) {
        const parsed = parseOtpParameters(data);
        if (parsed) accounts.push(parsed);
      }
    } else if (wireType === 0) {
      const { next: after } = readVarint(bytes, pos);
      pos = after;
    } else if (wireType === 5) {
      pos += 4;
    } else if (wireType === 1) {
      pos += 8;
    } else {
      break;
    }
  }
  return accounts;
}

export function parseAny2FAQrText(
  rawText: string
): Array<TotpConfig & { title: string; username: string }> {
  const trimmed = rawText.trim();
  if (trimmed.startsWith('otpauth-migration://')) {
    return decodeGoogleAuthMigrationUri(trimmed);
  }
  if (trimmed.startsWith('otpauth://')) {
    return [parseOtpAuthUri(trimmed)];
  }
  if (isValidBase32Secret(trimmed)) {
    return [
      {
        title: '2FA Token',
        username: '',
        secret: cleanBase32Secret(trimmed),
        algorithm: 'SHA-1',
        digits: 6,
        period: 30,
      },
    ];
  }
  throw new Error('Unrecognized QR code. Expected a 2FA otpauth:// or Google Authenticator export QR.');
}
