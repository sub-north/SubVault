type Login = Readonly<{ url: string; username: string; password: string; deletedAt?: number }>;
export type FillLogin = Readonly<Pick<Login, 'username' | 'password'>>;
const CONTROL = /[\u0000-\u0020\u007f]/u;

function httpsOrigin(value: string): string | null {
  if (!value || value.length > 2048 || CONTROL.test(value) || !/^https:\/\//iu.test(value) || value.includes('\\')) return null;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password || !parsed.hostname || parsed.hostname.endsWith('.')) return null;
    return parsed.origin;
  } catch { return null; }
}

// Candidate app: returns a single active exact HTTPS match. Refuses ambiguity
// and an unavailable (locked) snapshot. Does not return any other fields.
export function selectAutofill(entries: readonly Login[] | null, committedOrigin: string): FillLogin | null {
  const origin = httpsOrigin(committedOrigin);
  if (!entries || !origin || origin !== committedOrigin) return null;
  let match: FillLogin | null = null;
  for (const entry of entries) {
    if (entry.deletedAt !== undefined || httpsOrigin(entry.url) !== origin) continue;
    if (match || !entry.username.trim() || !entry.password || entry.username.length > 512 || entry.password.length > 2048) return null;
    match = { username: entry.username, password: entry.password };
  }
  return match;
}
