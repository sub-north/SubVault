import { Check, Copy, QrCode, Search, ShieldCheck } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { generateTotpCode } from '../lib/totp';
import type { VaultEntry } from '../types/vault';

interface AuthenticatorViewProps {
  entries: VaultEntry[];
  onOpenImport2FA: () => void;
  onSelectEntry: (entry: VaultEntry) => void;
}

interface LiveCodeMap {
  [entryId: string]: {
    code: string;
    formatted: string;
    remaining: number;
    period: number;
  };
}

export const AuthenticatorView: React.FC<AuthenticatorViewProps> = ({
  entries,
  onOpenImport2FA,
  onSelectEntry,
}) => {
  const [query, setQuery] = useState('');
  const [liveCodes, setLiveCodes] = useState<LiveCodeMap>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const totpEntries = entries.filter((e) => !e.deletedAt && Boolean(e.totp));
  const filtered = totpEntries.filter((e) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      e.title.toLowerCase().includes(q) ||
      e.username.toLowerCase().includes(q) ||
      e.folder.toLowerCase().includes(q)
    );
  });

  useEffect(() => {
    let active = true;
    const refreshAll = async () => {
      const next: LiveCodeMap = {};
      for (const item of totpEntries) {
        if (!item.totp) continue;
        try {
          next[item.id] = await generateTotpCode(item.totp);
        } catch {
          // Ignore malformed secret
        }
      }
      if (active) setLiveCodes(next);
    };

    refreshAll();
    const interval = window.setInterval(refreshAll, 1000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [totpEntries.length, entries]);

  const handleCopy = async (id: string, code: string) => {
    await navigator.clipboard.writeText(code);
    setCopiedId(id);
    window.setTimeout(() => {
      setCopiedId((prev) => (prev === id ? null : prev));
    }, 1800);
  };

  return (
    <div className="mx-auto w-full max-w-5xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            2FA Authenticator
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Replaces Google Authenticator &amp; Apple 2FA in one offline screen. Tap any code to copy.
          </p>
        </div>
        <button
          type="button"
          onClick={onOpenImport2FA}
          className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-teal-600 px-4 py-2 text-sm font-semibold text-white hover:bg-teal-500 whitespace-nowrap shrink-0"
        >
          <QrCode className="h-4 w-4" />
          <span>Import Google Auth / QR</span>
        </button>
      </div>

      {totpEntries.length > 0 && (
        <div className="relative">
          <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter 2FA codes by service, email, or folder..."
            className="min-h-[44px] w-full rounded-xl border border-slate-200 bg-white pl-10 pr-4 text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-500 focus:outline-none dark:border-slate-800 dark:bg-[#111923] dark:text-white"
          />
        </div>
      )}

      {filtered.length === 0 ? (
        <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center dark:border-slate-800 dark:bg-[#111923]">
          <ShieldCheck className="mx-auto h-10 w-10 text-teal-500" />
          <h2 className="mt-3 text-lg font-semibold text-slate-900 dark:text-white">
            {totpEntries.length === 0 ? 'No 2FA Accounts Added Yet' : 'No matching 2FA accounts'}
          </h2>
          <p className="mx-auto mt-1.5 max-w-md text-sm text-slate-600 dark:text-slate-400">
            {totpEntries.length === 0
              ? 'Bring over all your tokens at once from Google Authenticator export QR codes, iOS Passwords CSV, or scan any new 2FA QR setup code.'
              : 'Try clearing your search filter.'}
          </p>
          {totpEntries.length === 0 && (
            <button
              type="button"
              onClick={onOpenImport2FA}
              className="mt-5 inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-teal-600 px-5 text-sm font-semibold text-white hover:bg-teal-500"
            >
              <QrCode className="h-4 w-4" />
              <span>Scan Google Auth Export QR</span>
            </button>
          )}
        </div>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {filtered.map((entry) => {
            const live = liveCodes[entry.id];
            const unusedBackupCount = entry.backupCodes.filter((c) => !c.used).length;
            const isCopied = copiedId === entry.id;

            return (
              <div
                key={entry.id}
                className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-4 transition-colors hover:border-teal-500/50 dark:border-slate-800 dark:bg-[#111923]"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <button
                      type="button"
                      onClick={() => onSelectEntry(entry)}
                      className="truncate text-left text-base font-semibold text-slate-900 hover:text-teal-600 dark:text-white dark:hover:text-teal-400"
                    >
                      {entry.title}
                    </button>
                    <div className="truncate text-xs text-slate-500 dark:text-slate-400">
                      {entry.username || entry.folder}
                    </div>
                  </div>
                  {live && (
                    <div className="flex items-center gap-1.5 shrink-0">
                      <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                        {live.remaining}s
                      </span>
                      <svg className="h-7 w-7 -rotate-90" viewBox="0 0 36 36" aria-hidden="true">
                        <circle
                          cx="18"
                          cy="18"
                          r="14"
                          fill="none"
                          className="stroke-slate-200 dark:stroke-slate-700"
                          strokeWidth="3.5"
                        />
                        <circle
                          cx="18"
                          cy="18"
                          r="14"
                          fill="none"
                          className={
                            live.remaining <= 5 ? 'stroke-amber-500' : 'stroke-teal-500'
                          }
                          strokeWidth="3.5"
                          strokeDasharray={`${(live.remaining / live.period) * 87.96} 87.96`}
                          strokeLinecap="round"
                        />
                      </svg>
                    </div>
                  )}
                </div>

                <button
                  type="button"
                  disabled={!live}
                  onClick={() => live && handleCopy(entry.id, live.code)}
                  className="mt-4 flex min-h-[52px] w-full items-center justify-between rounded-xl border border-slate-200 bg-slate-50 px-3.5 transition-colors hover:bg-slate-100 dark:border-slate-700/70 dark:bg-slate-900/70 dark:hover:bg-slate-900"
                >
                  <span className="font-mono text-2xl font-semibold tracking-wider text-slate-900 dark:text-teal-300 tabular-nums">
                    {live ? live.formatted : '--- ---'}
                  </span>
                  <span className="inline-flex items-center gap-1 text-xs font-semibold text-slate-600 dark:text-slate-300">
                    {isCopied ? (
                      <>
                        <Check className="h-4 w-4 text-emerald-500" />
                        <span className="text-emerald-600 dark:text-emerald-400">Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-4 w-4" />
                        <span>Copy</span>
                      </>
                    )}
                  </span>
                </button>

                <div className="mt-3 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                  <span>
                    {entry.backupCodes.length > 0
                      ? `${unusedBackupCount} backup codes left`
                      : 'No backup codes saved'}
                  </span>
                  <button
                    type="button"
                    onClick={() => onSelectEntry(entry)}
                    className="font-medium text-teal-600 hover:underline dark:text-teal-400"
                  >
                    Open entry
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
