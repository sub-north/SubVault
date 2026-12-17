import { QrCode, RefreshCw, X } from 'lucide-react';
import React, { useState } from 'react';
import { parseBulkBackupCodes } from '../lib/backupCodes';
import {
  generateId,
  generateMemorablePassphrase,
  generateRandomPassword,
} from '../lib/crypto';
import { cleanBase32Secret, isValidBase32Secret, parseAny2FAQrText } from '../lib/totp';
import type { BackupCodeItem, TotpConfig, VaultEntry } from '../types/vault';
import { QrScannerModal } from './QrScannerModal';

interface EntryEditorModalProps {
  initialEntry?: VaultEntry | null;
  folders: string[];
  onSave: (entry: VaultEntry) => void;
  onClose: () => void;
}

export const EntryEditorModal: React.FC<EntryEditorModalProps> = ({
  initialEntry,
  folders,
  onSave,
  onClose,
}) => {
  const [title, setTitle] = useState(initialEntry?.title ?? '');
  const [username, setUsername] = useState(initialEntry?.username ?? '');
  const [password, setPassword] = useState(initialEntry?.password ?? '');
  const [url, setUrl] = useState(initialEntry?.url ?? '');
  const [folder, setFolder] = useState(initialEntry?.folder ?? folders[0] ?? 'Personal');
  const [customFolder, setCustomFolder] = useState('');
  const [notes, setNotes] = useState(initialEntry?.notes ?? '');
  const [favorite, setFavorite] = useState(initialEntry?.favorite ?? false);

  const [totpSecret, setTotpSecret] = useState(initialEntry?.totp?.secret ?? '');
  const [totpDigits, setTotpDigits] = useState<6 | 8>(initialEntry?.totp?.digits ?? 6);
  const [totpPeriod, setTotpPeriod] = useState(initialEntry?.totp?.period ?? 30);
  const [totpAlgo, setTotpAlgo] = useState<TotpConfig['algorithm']>(
    initialEntry?.totp?.algorithm ?? 'SHA-1'
  );

  const [backupCodes, setBackupCodes] = useState<BackupCodeItem[]>(
    initialEntry?.backupCodes ?? []
  );
  const [bulkPaste, setBulkPaste] = useState('');
  const [showQrScanner, setShowQrScanner] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleQrScanned = (rawText: string) => {
    setShowQrScanner(false);
    setError(null);
    try {
      const parsed = parseAny2FAQrText(rawText);
      const first = parsed[0];
      if (!first) return;
      setTotpSecret(first.secret);
      setTotpDigits(first.digits);
      setTotpPeriod(first.period);
      setTotpAlgo(first.algorithm);
      if (!title.trim() && first.title) setTitle(first.title);
      if (!username.trim() && first.username) setUsername(first.username);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not parse 2FA QR code.');
    }
  };

  const handleBulkPasteConvert = () => {
    const parsed = parseBulkBackupCodes(bulkPaste);
    if (parsed.length === 0) return;
    const seen = new Set(backupCodes.map((c) => c.code));
    const uniqueNew = parsed.filter((p) => !seen.has(p.code));
    setBackupCodes((prev) => [...prev, ...uniqueNew]);
    setBulkPaste('');
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!title.trim()) {
      setError('Give this connection a clear name (e.g. Gmail, Monzo, GitHub).');
      return;
    }

    let totpConfig: TotpConfig | undefined = undefined;
    if (totpSecret.trim()) {
      if (totpSecret.trim().startsWith('otpauth://')) {
        try {
          const parsed = parseAny2FAQrText(totpSecret.trim())[0];
          totpConfig = {
            secret: parsed.secret,
            issuer: parsed.issuer || title.trim(),
            label: parsed.label || username.trim(),
            algorithm: parsed.algorithm,
            digits: parsed.digits,
            period: parsed.period,
          };
        } catch (err) {
          setError(err instanceof Error ? err.message : 'Invalid otpauth link.');
          return;
        }
      } else {
        if (!isValidBase32Secret(totpSecret)) {
          setError('2FA Secret Key should be Base32 letters (A–Z) and digits (2–7).');
          return;
        }
        totpConfig = {
          secret: cleanBase32Secret(totpSecret),
          issuer: title.trim(),
          label: username.trim(),
          algorithm: totpAlgo,
          digits: totpDigits,
          period: totpPeriod,
        };
      }
    }

    let finalCodes = backupCodes;
    if (bulkPaste.trim()) {
      const extra = parseBulkBackupCodes(bulkPaste);
      const seen = new Set(finalCodes.map((c) => c.code));
      finalCodes = [...finalCodes, ...extra.filter((x) => !seen.has(x.code))];
    }

    const chosenFolder =
      folder === '__new__' ? customFolder.trim() || 'Personal' : folder || 'Personal';
    const now = Date.now();

    onSave({
      id: initialEntry?.id ?? generateId(),
      title: title.trim(),
      username: username.trim(),
      password,
      url: url.trim(),
      folder: chosenFolder,
      notes: notes.trim(),
      totp: totpConfig,
      backupCodes: finalCodes,
      favorite,
      createdAt: initialEntry?.createdAt ?? now,
      updatedAt: now,
      deletedAt: undefined,
    });
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-black/70 p-0 backdrop-blur-sm sm:items-center sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-label={initialEntry ? 'Edit connection' : 'Add new connection'}
    >
      <div className="flex max-h-[92vh] w-full max-w-xl flex-col rounded-t-3xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700/70 dark:bg-slate-900 sm:rounded-2xl">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
            {initialEntry ? `Edit ${initialEntry.title}` : 'New Connection'}
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
            aria-label="Close editor"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form id="entry-editor-form" onSubmit={handleSubmit} className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
          {error && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-sm text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                Service / App Name
              </label>
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. GitHub, Monzo, Apple ID"
                className="mt-1 min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                Folder
              </label>
              <select
                value={folder}
                onChange={(e) => setFolder(e.target.value)}
                className="mt-1 min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              >
                {folders.map((f) => (
                  <option key={f} value={f}>
                    {f}
                  </option>
                ))}
                <option value="__new__">+ Create new folder...</option>
              </select>
              {folder === '__new__' && (
                <input
                  type="text"
                  value={customFolder}
                  onChange={(e) => setCustomFolder(e.target.value)}
                  placeholder="New folder name"
                  className="mt-2 min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                />
              )}
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                Username or Email
              </label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="you@example.com"
                className="mt-1 min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                Website URL
              </label>
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://example.com"
                className="mt-1 min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              />
            </div>
          </div>

          <div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                Password
              </label>
              <div className="flex items-center gap-3 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => setPassword(generateRandomPassword({ length: 20 }))}
                  className="inline-flex items-center gap-1 text-teal-600 hover:underline dark:text-teal-400"
                >
                  <RefreshCw className="h-3 w-3" />
                  <span>Random 20</span>
                </button>
                <button
                  type="button"
                  onClick={() => setPassword(generateMemorablePassphrase())}
                  className="text-teal-600 hover:underline dark:text-teal-400"
                >
                  9 words
                </button>
              </div>
            </div>
            <input
              type="text"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter or generate password..."
              className="mt-1 min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3 font-mono text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
            />
          </div>

          {/* 2FA Authenticator Setup */}
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                2FA Authenticator Secret (Optional)
              </span>
              <button
                type="button"
                onClick={() => setShowQrScanner(true)}
                className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-teal-500/40 bg-teal-500/10 px-3 text-xs font-semibold text-teal-700 hover:bg-teal-500/20 dark:text-teal-300"
              >
                <QrCode className="h-3.5 w-3.5" />
                <span>Scan or Upload 2FA QR</span>
              </button>
            </div>
            <input
              type="text"
              value={totpSecret}
              onChange={(e) => setTotpSecret(e.target.value)}
              placeholder="Paste Base32 secret key or otpauth://totp/... link"
              className="mt-2 min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3 font-mono text-xs text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />
          </div>

          {/* Backup Codes Store */}
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Single-Use Backup / Recovery Codes ({backupCodes.length})
              </span>
              {bulkPaste.trim() && (
                <button
                  type="button"
                  onClick={handleBulkPasteConvert}
                  className="text-xs font-semibold text-teal-600 hover:underline dark:text-teal-400"
                >
                  Split into rows now
                </button>
              )}
            </div>
            <textarea
              rows={3}
              value={bulkPaste}
              onChange={(e) => setBulkPaste(e.target.value)}
              placeholder="Paste 8–10 recovery codes here (one per line or space-separated)..."
              className="mt-2 w-full rounded-xl border border-slate-300 bg-white p-2.5 font-mono text-xs text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />
            {backupCodes.length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {backupCodes.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() =>
                      setBackupCodes((prev) => prev.filter((item) => item.id !== c.id))
                    }
                    title="Click to remove code"
                    className="rounded-lg border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-700 hover:border-rose-400 hover:text-rose-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
                  >
                    {c.code} ×
                  </button>
                ))}
              </div>
            )}
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">
              Notes
            </label>
            <textarea
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="PINs, security answers, or helpful reminders..."
              className="mt-1 w-full rounded-xl border border-slate-300 bg-white p-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
            />
          </div>

          <label className="flex min-h-[44px] cursor-pointer items-center gap-2.5 text-sm text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={favorite}
              onChange={(e) => setFavorite(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-teal-600 focus:ring-teal-500"
            />
            <span>Pin as favorite connection</span>
          </label>
        </form>

        <div className="flex items-center justify-end gap-3 border-t border-slate-200 px-5 py-3.5 pb-safe dark:border-slate-800">
          <button
            type="button"
            onClick={onClose}
            className="min-h-[44px] rounded-xl border border-slate-300 px-4 text-sm font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            Cancel
          </button>
          <button
            type="submit"
            form="entry-editor-form"
            className="min-h-[44px] rounded-xl bg-teal-600 px-5 text-sm font-semibold text-white hover:bg-teal-500"
          >
            Save Connection
          </button>
        </div>
      </div>

      {showQrScanner && (
        <QrScannerModal
          title="Scan 2FA QR Code"
          subtitle="Scan a single otpauth:// QR code or upload a screenshot."
          onScan={handleQrScanned}
          onClose={() => setShowQrScanner(false)}
        />
      )}
    </div>
  );
};
