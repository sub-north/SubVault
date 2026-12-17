import {
  Check,
  CheckCircle2,
  ClipboardPaste,
  Copy,
  Edit3,
  ExternalLink,
  Eye,
  EyeOff,
  RotateCcw,
  Star,
  Trash2,
} from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { parseBulkBackupCodes } from '../lib/backupCodes';
import { generateTotpCode } from '../lib/totp';
import type { BackupCodeItem, VaultEntry } from '../types/vault';

interface EntryDetailPanelProps {
  entry: VaultEntry;
  onEdit: (entry: VaultEntry) => void;
  onDelete: (entry: VaultEntry) => void;
  onRestore?: (entry: VaultEntry) => void;
  onToggleFavorite: (entry: VaultEntry) => void;
  onUpdateBackupCodes: (entryId: string, backupCodes: BackupCodeItem[]) => void;
}

function getSafeExternalUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const parsed = new URL(candidate);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}

export const EntryDetailPanel: React.FC<EntryDetailPanelProps> = ({
  entry,
  onEdit,
  onDelete,
  onRestore,
  onToggleFavorite,
  onUpdateBackupCodes,
}) => {
  const [showPassword, setShowPassword] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [totpState, setTotpState] = useState<{
    code: string;
    formatted: string;
    remaining: number;
    period: number;
  } | null>(null);
  const [showQuickPaste, setShowQuickPaste] = useState(false);
  const [quickPasteText, setQuickPasteText] = useState('');

  useEffect(() => {
    setShowPassword(false);
    setShowQuickPaste(false);
    setQuickPasteText('');
  }, [entry.id]);

  useEffect(() => {
    if (!entry.totp) {
      setTotpState(null);
      return;
    }
    let active = true;
    const update = async () => {
      try {
        if (!entry.totp) return;
        const next = await generateTotpCode(entry.totp);
        if (active) setTotpState(next);
      } catch {
        if (active) setTotpState(null);
      }
    };
    update();
    const timer = window.setInterval(update, 1000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [entry.totp]);

  const copyText = async (label: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedField(label);
    window.setTimeout(() => {
      setCopiedField((prev) => (prev === label ? null : prev));
    }, 1800);
  };

  const handleToggleBackupCodeUsed = (codeId: string) => {
    const updated = entry.backupCodes.map((c) =>
      c.id === codeId
        ? { ...c, used: !c.used, usedAt: !c.used ? Date.now() : undefined }
        : c
    );
    onUpdateBackupCodes(entry.id, updated);
  };

  const handleAppendBackupCodes = () => {
    const parsed = parseBulkBackupCodes(quickPasteText);
    if (parsed.length === 0) return;
    const existingSet = new Set(entry.backupCodes.map((c) => c.code));
    const additions = parsed.filter((p) => !existingSet.has(p.code));
    onUpdateBackupCodes(entry.id, [...entry.backupCodes, ...additions]);
    setQuickPasteText('');
    setShowQuickPaste(false);
  };

  const unusedCount = entry.backupCodes.filter((c) => !c.used).length;
  const safeHref = getSafeExternalUrl(entry.url);

  return (
    <div className="space-y-6">
      {/* Header Row */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-5 dark:border-slate-800">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2.5">
            <h2 className="truncate text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
              {entry.title}
            </h2>
            <button
              type="button"
              onClick={() => onToggleFavorite(entry)}
              className="flex min-h-[40px] min-w-[40px] items-center justify-center rounded-xl text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
              aria-label={entry.favorite ? 'Remove from favorites' : 'Add to favorites'}
            >
              <Star
                className={`h-5 w-5 ${entry.favorite ? 'fill-amber-400 text-amber-400' : ''}`}
              />
            </button>
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span>{entry.folder || 'Personal'}</span>
            <span aria-hidden="true">·</span>
            <span>Updated {new Date(entry.updatedAt).toLocaleDateString()}</span>
            {entry.totp && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-teal-600 dark:text-teal-400">2FA Active</span>
              </>
            )}
            {entry.deletedAt && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-rose-600 dark:text-rose-400">In Trash</span>
              </>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {entry.deletedAt && onRestore ? (
            <button
              type="button"
              onClick={() => onRestore(entry)}
              className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-teal-600 px-4 py-2 text-sm font-semibold text-white hover:bg-teal-500 whitespace-nowrap"
            >
              <RotateCcw className="h-4 w-4" />
              <span>Restore</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => onEdit(entry)}
              className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700 whitespace-nowrap"
            >
              <Edit3 className="h-4 w-4" />
              <span>Edit</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => onDelete(entry)}
            className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 text-rose-600 hover:bg-rose-500/20 dark:text-rose-400"
            aria-label={entry.deletedAt ? 'Permanently delete entry' : 'Move entry to trash'}
          >
            <Trash2 className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Credentials Section */}
      <div className="divide-y divide-slate-200 rounded-2xl border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-[#1E293B]">
        {/* Username */}
        <div className="flex items-center justify-between gap-3 px-4 py-3.5">
          <div className="min-w-0 flex-1">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Username / Email
            </div>
            <div className="mt-0.5 truncate text-sm font-medium text-slate-900 dark:text-white">
              {entry.username || <span className="text-slate-400">Not set</span>}
            </div>
          </div>
          {entry.username && (
            <button
              type="button"
              onClick={() => copyText('username', entry.username)}
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-slate-200 px-3.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              {copiedField === 'username' ? (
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
            </button>
          )}
        </div>

        {/* Password */}
        <div className="flex items-center justify-between gap-3 px-4 py-3.5">
          <div className="min-w-0 flex-1">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Password</div>
            <div className="mt-0.5 font-mono text-sm text-slate-900 dark:text-white break-all">
              {entry.password ? (
                showPassword ? (
                  entry.password
                ) : (
                  '••••••••••••••••'
                )
              ) : (
                <span className="font-sans text-slate-400">Not set</span>
              )}
            </div>
          </div>
          {entry.password && (
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                className="flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl border border-slate-200 text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                aria-label={showPassword ? 'Hide password' : 'Reveal password'}
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
              <button
                type="button"
                onClick={() => copyText('password', entry.password)}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl bg-teal-600 px-3.5 text-xs font-semibold text-white hover:bg-teal-500 whitespace-nowrap shrink-0"
              >
                {copiedField === 'password' ? (
                  <>
                    <Check className="h-4 w-4" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-4 w-4" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
          )}
        </div>

        {/* Website URL */}
        {entry.url && (
          <div className="flex items-center justify-between gap-3 px-4 py-3.5">
            <div className="min-w-0 flex-1">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Website</div>
              <div className="mt-0.5 truncate text-sm text-slate-800 dark:text-slate-200">
                {entry.url}
              </div>
            </div>
            {safeHref && (
              <a
                href={safeHref}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-slate-200 px-3.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                <span>Open</span>
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            )}
          </div>
        )}
      </div>

      {/* Live 2FA Code Card */}
      {entry.totp && (
        <div className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#1E293B]">
          <div className="flex items-center justify-between gap-4">
            <div>
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Live 2FA Authenticator Code
              </div>
              <div className="mt-1 font-mono text-3xl font-semibold tracking-wider text-slate-900 dark:text-teal-300 tabular-nums">
                {totpState ? totpState.formatted : '--- ---'}
              </div>
              <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                Refreshes in {totpState ? totpState.remaining : '--'}s
              </div>
            </div>

            <div className="flex items-center gap-3">
              {totpState && (
                <svg className="h-11 w-11 -rotate-90" viewBox="0 0 36 36" aria-hidden="true">
                  <circle
                    cx="18"
                    cy="18"
                    r="15"
                    fill="none"
                    className="stroke-slate-200 dark:stroke-slate-700"
                    strokeWidth="3"
                  />
                  <circle
                    cx="18"
                    cy="18"
                    r="15"
                    fill="none"
                    className={
                      totpState.remaining <= 5 ? 'stroke-amber-500' : 'stroke-teal-500'
                    }
                    strokeWidth="3"
                    strokeDasharray={`${(totpState.remaining / totpState.period) * 94.25} 94.25`}
                    strokeLinecap="round"
                  />
                </svg>
              )}
              <button
                type="button"
                disabled={!totpState}
                onClick={() => totpState && copyText('totp', totpState.code)}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl bg-teal-600 px-4 text-xs font-semibold text-white hover:bg-teal-500 disabled:opacity-40 whitespace-nowrap shrink-0"
              >
                {copiedField === 'totp' ? (
                  <>
                    <Check className="h-4 w-4" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-4 w-4" />
                    <span>Copy Code</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Backup / Single-Use Recovery Codes Store */}
      <div className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#1E293B]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              2FA Backup & Recovery Codes
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {entry.backupCodes.length === 0
                ? 'No single-use backup codes saved for this account yet'
                : `${unusedCount} of ${entry.backupCodes.length} spare codes remaining`}
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowQuickPaste((v) => !v)}
            className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-300 px-3 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <ClipboardPaste className="h-3.5 w-3.5 text-teal-500" />
            <span>{showQuickPaste ? 'Cancel' : 'Paste Codes'}</span>
          </button>
        </div>

        {showQuickPaste && (
          <div className="mt-3 space-y-2.5 border-t border-slate-200 pt-3 dark:border-slate-800">
            <textarea
              rows={4}
              value={quickPasteText}
              onChange={(e) => setQuickPasteText(e.target.value)}
              placeholder="Paste recovery codes from Google, GitHub, Discord, or Apple (one per line or space-separated)..."
              className="w-full rounded-xl border border-slate-300 bg-slate-50 p-3 font-mono text-xs text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />
            <div className="flex justify-end">
              <button
                type="button"
                disabled={!quickPasteText.trim()}
                onClick={handleAppendBackupCodes}
                className="min-h-[40px] rounded-xl bg-teal-600 px-4 text-xs font-semibold text-white hover:bg-teal-500 disabled:opacity-40"
              >
                Split & Save Codes
              </button>
            </div>
          </div>
        )}

        {entry.backupCodes.length > 0 && (
          <div className="mt-3 divide-y divide-slate-100 border-t border-slate-200 dark:divide-slate-800 dark:border-slate-800">
            {entry.backupCodes.map((item) => (
              <div
                key={item.id}
                className="flex items-center justify-between gap-3 py-2.5"
              >
                <div className="min-w-0 flex-1">
                  <div
                    className={`font-mono text-sm tabular-nums ${
                      item.used
                        ? 'text-slate-400 line-through dark:text-slate-500'
                        : 'font-medium text-slate-900 dark:text-slate-100'
                    }`}
                  >
                    {item.code}
                  </div>
                  {item.used && item.usedAt && (
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      Marked used {new Date(item.usedAt).toLocaleDateString()}
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => handleToggleBackupCodeUsed(item.id)}
                    className={`inline-flex min-h-[38px] items-center gap-1 rounded-lg px-2.5 text-xs font-medium transition-colors ${
                      item.used
                        ? 'text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800'
                        : 'text-emerald-700 hover:bg-emerald-500/10 dark:text-emerald-400'
                    }`}
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    <span>{item.used ? 'Used' : 'Mark Used'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => copyText(`backup-${item.id}`, item.code)}
                    className="inline-flex min-h-[38px] items-center gap-1 rounded-lg border border-slate-200 px-3 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                  >
                    {copiedField === `backup-${item.id}` ? (
                      <Check className="h-3.5 w-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    <span>{copiedField === `backup-${item.id}` ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Notes */}
      {entry.notes && (
        <div className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#1E293B]">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Notes</div>
          <p className="mt-1.5 whitespace-pre-wrap text-sm leading-relaxed text-slate-700 dark:text-slate-300">
            {entry.notes}
          </p>
        </div>
      )}
    </div>
  );
};
