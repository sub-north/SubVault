import type { BackupCodeItem } from '../types/vault';
import { generateId } from './crypto';

/**
 * Splits pasted blocks of single-use 2FA recovery codes (from Google, GitHub, Discord, Apple, Steam, etc.)
 * into clean individual checkable items.
 */
export function parseBulkBackupCodes(rawInput: string): BackupCodeItem[] {
  const lines = rawInput
    .replace(/\r\n/g, '\n')
    .split(/[\n,;]+/)
    .map((line) => line.trim())
    .filter(Boolean);

  const codes: string[] = [];

  for (const line of lines) {
    // Strip common leading list prefixes like "1.", "1)", "[ ]", "-"
    const stripped = line
      .replace(/^(\[[\sxX]?\]|\d{1,2}[.):]|[-*•])\s*/, '')
      .trim();

    if (!stripped) continue;

    // If a line contains two side-by-side backup codes separated by multiple spaces or tabs (common in Google/Discord 2-column exports)
    const columns = stripped.split(/\s{2,}|\t+/).map((c) => c.trim()).filter(Boolean);
    if (columns.length > 1) {
      for (const col of columns) {
        if (col.length >= 4) codes.push(col);
      }
      continue;
    }

    // Handle single space-separated tokens when multiple distinct 6+ char codes sit on one line (like "abcd-1234 efgh-5678")
    const spaceParts = stripped.split(/\s+/);
    if (spaceParts.length >= 2 && spaceParts.every((p) => p.length >= 5 && /[a-zA-Z0-9-]/.test(p))) {
      // Check if it looks like a single 8-digit spaced Google code "1234 5678" (2 groups of 4 digits)
      if (spaceParts.length === 2 && /^\d{4}$/.test(spaceParts[0]) && /^\d{4}$/.test(spaceParts[1])) {
        codes.push(`${spaceParts[0]} ${spaceParts[1]}`);
      } else {
        for (const p of spaceParts) codes.push(p);
      }
      continue;
    }

    codes.push(stripped);
  }

  const seen = new Set<string>();
  const uniqueCodes: BackupCodeItem[] = [];
  for (const code of codes) {
    if (seen.has(code)) continue;
    seen.add(code);
    uniqueCodes.push({
      id: generateId(),
      code,
      used: false,
    });
  }
  return uniqueCodes;
}
