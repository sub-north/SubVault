import type { TotpConfig, VaultEntry } from '../types/vault';
import { generateId } from './crypto';
import { cleanBase32Secret, isValidBase32Secret, parseOtpAuthUri } from './totp';

export interface ImportedPreviewEntry {
  tempId: string;
  title: string;
  username: string;
  password: string;
  url: string;
  folder: string;
  notes: string;
  totp?: TotpConfig;
  sourceLabel: string;
  isDuplicate: boolean;
}

export function guessFolderFromUrlOrTitle(url: string, title: string): string {
  const hay = `${url} ${title}`.toLowerCase();
  if (/(bank|chase|hsbc|monzo|revolut|paypal|stripe|amex|visa|barclays|natwest|wise|coinbase|kraken)/.test(hay)) {
    return 'Banking';
  }
  if (/(github|gitlab|figma|slack|notion|linear|vercel|aws|cloudflare|google workspace|microsoft|jira|atlassian)/.test(hay)) {
    return 'Work';
  }
  if (/(steam|xbox|playstation|nintendo|epicgames|twitch|riot|battlenet|roblox|minecraft)/.test(hay)) {
    return 'Gaming';
  }
  if (/(amazon|ebay|etsy|shopify|asos|ikea|argos|target|walmart|deliveroo|ubereats)/.test(hay)) {
    return 'Shopping';
  }
  if (/(reddit|discord|instagram|tiktok|facebook|twitter|x\.com|linkedin|youtube|spotify|netflix)/.test(hay)) {
    return 'Social';
  }
  if (/(192\.168|10\.0\.|router|nas|plex|synology|unifi|homeassistant|tailscale|pihole)/.test(hay)) {
    return 'Home Network';
  }
  return 'Personal';
}

export function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  const clean = text.replace(/^\uFEFF/, '');
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    if (inQuotes) {
      if (ch === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (clean[i + 1] === '\n') i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((cell) => cell.trim().length > 0));
}

function parseTotpField(raw?: string): TotpConfig | undefined {
  if (!raw || !raw.trim()) return undefined;
  const trimmed = raw.trim();
  if (trimmed.startsWith('otpauth://')) {
    try {
      const parsed = parseOtpAuthUri(trimmed);
      return {
        secret: parsed.secret,
        issuer: parsed.issuer,
        label: parsed.label,
        algorithm: parsed.algorithm,
        digits: parsed.digits,
        period: parsed.period,
      };
    } catch {
      return undefined;
    }
  }
  if (isValidBase32Secret(trimmed)) {
    return {
      secret: cleanBase32Secret(trimmed),
      algorithm: 'SHA-1',
      digits: 6,
      period: 30,
    };
  }
  return undefined;
}

function isDuplicateAgainstVault(
  candidate: { title: string; username: string; url: string },
  existing: VaultEntry[]
): boolean {
  const normUser = candidate.username.trim().toLowerCase();
  const normTitle = candidate.title.trim().toLowerCase();
  const normUrl = candidate.url.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');

  return existing.some((e) => {
    if (e.deletedAt) return false;
    const eUser = e.username.trim().toLowerCase();
    const eTitle = e.title.trim().toLowerCase();
    const eUrl = e.url.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    const sameAccount = normUser && eUser === normUser;
    const sameSite = (normUrl && eUrl && normUrl === eUrl) || (normTitle && eTitle === normTitle);
    return Boolean(sameAccount && sameSite);
  });
}

export function parseCsvImport(
  csvText: string,
  existingEntries: VaultEntry[]
): ImportedPreviewEntry[] {
  const rows = parseCsvRows(csvText);
  if (rows.length < 2) {
    throw new Error('CSV file must include a header row and at least one password row.');
  }

  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const findCol = (candidates: string[]) =>
    headers.findIndex((h) => candidates.some((c) => h === c || h.includes(c)));

  const titleCol = findCol(['title', 'name', 'service', 'account']);
  const urlCol = findCol(['url', 'website', 'uri', 'login_uri', 'origin', 'hostname']);
  const userCol = findCol(['username', 'login_username', 'user', 'email', 'login']);
  const passCol = findCol(['password', 'login_password', 'pass']);
  const notesCol = findCol(['notes', 'note', 'extra', 'comment']);
  const folderCol = findCol(['folder', 'group', 'category']);
  const totpCol = findCol(['otpauth', 'totp', 'login_totp', '2fa']);

  const isAppleCsv = headers.includes('otpauth') && headers.includes('title');
  const sourceLabel = isAppleCsv ? 'iOS / Apple Passwords CSV' : 'Browser CSV';

  const results: ImportedPreviewEntry[] = [];
  for (let i = 1; i < rows.length; i++) {
    const row = rows[i];
    const url = urlCol >= 0 ? (row[urlCol] || '').trim() : '';
    const rawTitle = titleCol >= 0 ? (row[titleCol] || '').trim() : '';
    const username = userCol >= 0 ? (row[userCol] || '').trim() : '';
    const password = passCol >= 0 ? (row[passCol] || '') : '';
    const notes = notesCol >= 0 ? (row[notesCol] || '').trim() : '';
    const rawFolder = folderCol >= 0 ? (row[folderCol] || '').trim() : '';
    const totp = totpCol >= 0 ? parseTotpField(row[totpCol]) : undefined;

    if (!rawTitle && !url && !username && !password && !totp) continue;

    let title = rawTitle;
    if (!title && url) {
      try {
        title = new URL(url.startsWith('http') ? url : `https://${url}`).hostname.replace(/^www\./, '');
      } catch {
        title = url;
      }
    }
    if (!title) title = username || 'Imported Login';

    const folder = rawFolder || guessFolderFromUrlOrTitle(url, title);
    results.push({
      tempId: generateId(),
      title,
      username,
      password,
      url,
      folder,
      notes,
      totp,
      sourceLabel,
      isDuplicate: isDuplicateAgainstVault({ title, username, url }, existingEntries),
    });
  }
  return results;
}

export function parseJsonImport(
  jsonText: string,
  existingEntries: VaultEntry[]
): ImportedPreviewEntry[] {
  const parsed = JSON.parse(jsonText) as {
    folders?: Array<{ id: string; name: string }>;
    items?: Array<{
      name?: string;
      notes?: string;
      folderId?: string | null;
      login?: {
        username?: string;
        password?: string;
        totp?: string;
        uris?: Array<{ uri?: string }>;
      };
    }>;
  };

  if (!Array.isArray(parsed.items)) {
    throw new Error('Unsupported JSON export format. Expected Bitwarden-style items array.');
  }

  const folderMap = new Map<string, string>();
  for (const f of parsed.folders ?? []) {
    folderMap.set(f.id, f.name);
  }

  const results: ImportedPreviewEntry[] = [];
  for (const item of parsed.items) {
    if (!item.login) continue;
    const title = (item.name || 'Imported Login').trim();
    const username = (item.login.username || '').trim();
    const password = item.login.password || '';
    const url = (item.login.uris?.[0]?.uri || '').trim();
    const notes = (item.notes || '').trim();
    const folder =
      (item.folderId && folderMap.get(item.folderId)) || guessFolderFromUrlOrTitle(url, title);
    const totp = parseTotpField(item.login.totp);

    results.push({
      tempId: generateId(),
      title,
      username,
      password,
      url,
      folder,
      notes,
      totp,
      sourceLabel: 'Bitwarden JSON',
      isDuplicate: isDuplicateAgainstVault({ title, username, url }, existingEntries),
    });
  }
  return results;
}
