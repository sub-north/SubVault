import { Check, FileSpreadsheet, QrCode, Upload, X } from 'lucide-react';
import React, { useRef, useState } from 'react';
import { generateId } from '../lib/crypto';
import {
  type ImportedPreviewEntry,
  guessFolderFromUrlOrTitle,
  parseCsvImport,
  parseJsonImport,
} from '../lib/importers';
import { parseAny2FAQrText } from '../lib/totp';
import type { VaultEntry } from '../types/vault';
import { QrScannerModal } from './QrScannerModal';

interface ImportModalProps {
  existingEntries: VaultEntry[];
  initialTab?: 'passwords' | '2fa';
  onImportEntries: (entries: VaultEntry[]) => void;
  onClose: () => void;
}

export const ImportModal: React.FC<ImportModalProps> = ({
  existingEntries,
  initialTab = 'passwords',
  onImportEntries,
  onClose,
}) => {
  const [tab, setTab] = useState<'passwords' | '2fa'>(initialTab);
  const [preview, setPreview] = useState<ImportedPreviewEntry[]>([]);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [manual2FAInput, setManual2FAInput] = useState('');
  const [showQrModal, setShowQrModal] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const loadPreviewItems = (items: ImportedPreviewEntry[]) => {
    setPreview(items);
    const nextSelected = new Set<string>();
    for (const item of items) {
      if (!item.isDuplicate) nextSelected.add(item.tempId);
    }
    setSelectedIds(nextSelected);
  };

  const handlePasswordFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    try {
      const text = await file.text();
      const parsed = file.name.toLowerCase().endsWith('.json')
        ? parseJsonImport(text, existingEntries)
        : parseCsvImport(text, existingEntries);
      if (parsed.length === 0) {
        setError('No password rows found in that file.');
        return;
      }
      loadPreviewItems(parsed);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to parse password export file.');
    } finally {
      e.target.value = '';
    }
  };

  const handleParse2FAText = (rawText: string) => {
    setError(null);
    try {
      const tokens = parseAny2FAQrText(rawText);
      if (tokens.length === 0) {
        setError('No TOTP 2FA accounts found in that QR code.');
        return;
      }
      const mapped: ImportedPreviewEntry[] = tokens.map((t) => {
        const title = t.title || t.issuer || 'Imported 2FA';
        const matchExisting = existingEntries.some(
          (e) =>
            !e.deletedAt &&
            e.totp?.secret === t.secret
        );
        return {
          tempId: generateId(),
          title,
          username: t.username || '',
          password: '',
          url: '',
          folder: guessFolderFromUrlOrTitle('', title),
          notes: '',
          totp: {
            secret: t.secret,
            issuer: t.issuer,
            label: t.label,
            algorithm: t.algorithm,
            digits: t.digits,
            period: t.period,
          },
          sourceLabel: rawText.startsWith('otpauth-migration://')
            ? 'Google Authenticator Export'
            : '2FA QR / Key',
          isDuplicate: matchExisting,
        };
      });
      loadPreviewItems(mapped);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not decode 2FA code.');
    }
  };

  const toggleItem = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleCommitImport = () => {
    const now = Date.now();
    const toSave: VaultEntry[] = preview
      .filter((item) => selectedIds.has(item.tempId))
      .map((item) => ({
        id: generateId(),
        title: item.title,
        username: item.username,
        password: item.password,
        url: item.url,
        folder: item.folder,
        notes: item.notes,
        totp: item.totp,
        backupCodes: [],
        favorite: false,
        createdAt: now,
        updatedAt: now,
      }));
    if (toSave.length === 0) return;
    onImportEntries(toSave);
    onClose();
  };

  return (
    <div
      className="vault-import-overlay fixed inset-0 z-50 flex items-end justify-center bg-black/70 p-0 backdrop-blur-sm sm:items-center sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Import Passwords and 2FA Codes"
    >
      <div className="vault-import-panel flex max-h-[92vh] w-full max-w-2xl flex-col rounded-t-3xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700/70 dark:bg-slate-900 sm:rounded-2xl">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <div>
            <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
              Bring Your Logins &amp; 2FA Local
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Everything is parsed directly in your browser—nothing is uploaded anywhere.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
            aria-label="Close import modal"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Mode Switcher */}
        <div className="border-b border-slate-200 px-5 py-3 dark:border-slate-800">
          <div className="grid grid-cols-2 gap-1 rounded-xl bg-slate-100 p-1 dark:bg-slate-950">
            <button
              type="button"
              onClick={() => {
                setTab('passwords');
                setPreview([]);
                setError(null);
              }}
              className={`min-h-[40px] rounded-lg text-xs font-semibold transition-colors ${
                tab === 'passwords'
                  ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
              }`}
            >
              Passwords (iOS / Chrome)
            </button>
            <button
              type="button"
              onClick={() => {
                setTab('2fa');
                setPreview([]);
                setError(null);
              }}
              className={`min-h-[40px] rounded-lg text-xs font-semibold transition-colors ${
                tab === '2fa'
                  ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
              }`}
            >
              2FA (Google Auth / QR)
            </button>
          </div>
        </div>

        <div className="vault-import-body flex-1 space-y-4 overflow-y-auto px-5 py-4">
          {error && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          {tab === 'passwords' ? (
            <div className="space-y-4">
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs leading-relaxed text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                <div className="font-semibold text-slate-900 dark:text-white">
                  How to export from iPhone, Mac, or Browser:
                </div>
                <ul className="mt-1.5 list-disc space-y-1 pl-4">
                  <li>
                    <strong>Apple / iOS Passwords</strong>: On Mac or iOS Passwords, export passwords to a <code className="font-mono">.csv</code> file (Apple CSVs automatically include attached 2FA codes too!).
                  </li>
                  <li>
                    <strong>Opera GX / Chrome / Edge / Brave</strong>: Settings → Password Manager → Settings → Export passwords (<code className="font-mono">.csv</code>).
                  </li>
                  <li>
                    <strong>Bitwarden</strong>: Export Vault as <code className="font-mono">.json</code> or <code className="font-mono">.csv</code>.
                  </li>
                </ul>
              </div>

              <input
                ref={fileRef}
                type="file"
                accept=".csv,.json,text/csv,application/json"
                onChange={handlePasswordFile}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => fileRef.current?.click()}
                className="flex min-h-[96px] w-full flex-col items-center justify-center gap-2 rounded-2xl border-2 border-dashed border-slate-300 bg-slate-50/70 p-4 text-center transition-colors hover:border-teal-500 hover:bg-teal-500/5 dark:border-slate-700 dark:bg-slate-950/40"
              >
                <FileSpreadsheet className="h-7 w-7 text-teal-500" />
                <span className="text-sm font-semibold text-slate-900 dark:text-white">
                  Choose CSV or JSON Export File
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  Browser CSV exports are unencrypted. Keep the file local, review the import, then remove the export.
                </span>
              </button>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs leading-relaxed text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                <div className="font-semibold text-slate-900 dark:text-white">
                  Replace Google Authenticator in one scan:
                </div>
                <p className="mt-1">
                  In Google Authenticator tap <strong>Menu → Transfer accounts → Export accounts</strong>, then scan or upload a screenshot of the export QR code. All accounts decode cleanly offline!
                </p>
              </div>

              <button
                type="button"
                onClick={() => setShowQrModal(true)}
                className="inline-flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-teal-600 px-4 text-sm font-semibold text-white hover:bg-teal-500"
              >
                <QrCode className="h-5 w-5" />
                <span>Scan or Upload 2FA / Google Auth QR</span>
              </button>

              <div className="border-t border-slate-200 pt-3 dark:border-slate-800">
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                  Or paste an otpauth:// link, Google migration link, or Base32 secret
                </label>
                <div className="mt-1.5 flex gap-2">
                  <input
                    type="text"
                    value={manual2FAInput}
                    onChange={(e) => setManual2FAInput(e.target.value)}
                    placeholder="otpauth-migration://offline?data=... or otpauth://totp/..."
                    className="min-h-[44px] flex-1 rounded-xl border border-slate-300 bg-white px-3 font-mono text-xs text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                  />
                  <button
                    type="button"
                    disabled={!manual2FAInput.trim()}
                    onClick={() => handleParse2FAText(manual2FAInput)}
                    className="min-h-[44px] rounded-xl border border-slate-300 px-4 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-40 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800"
                  >
                    Decode
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Preview Checklist */}
          {preview.length > 0 && (
            <div className="space-y-2.5 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-900 dark:text-white">
                  Ready to import ({selectedIds.size} of {preview.length} selected)
                </span>
                <button
                  type="button"
                  onClick={() =>
                    setSelectedIds(
                      selectedIds.size === preview.length
                        ? new Set()
                        : new Set(preview.map((p) => p.tempId))
                    )
                  }
                  className="font-medium text-teal-600 hover:underline dark:text-teal-400"
                >
                  {selectedIds.size === preview.length ? 'Deselect all' : 'Select all'}
                </button>
              </div>

              <div className="max-h-60 divide-y divide-slate-200 overflow-y-auto rounded-xl border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
                {preview.map((item) => {
                  const checked = selectedIds.has(item.tempId);
                  return (
                    <label
                      key={item.tempId}
                      className="flex min-h-[52px] cursor-pointer items-center gap-3 px-3.5 py-2 hover:bg-slate-50 dark:hover:bg-slate-800/60"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleItem(item.tempId)}
                        className="h-4 w-4 rounded border-slate-300 text-teal-600 focus:ring-teal-500"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-sm font-medium text-slate-900 dark:text-white">
                          {item.title}
                        </div>
                        <div className="truncate text-xs text-slate-500 dark:text-slate-400">
                          {item.username || 'No username'} · {item.folder}
                          {item.totp ? ' · Includes 2FA' : ''}
                          {item.isDuplicate ? ' · Already in vault' : ''}
                        </div>
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-3 border-t border-slate-200 px-5 py-3.5 pb-safe dark:border-slate-800">
          <button
            type="button"
            onClick={onClose}
            className="min-h-[44px] rounded-xl border border-slate-300 px-4 text-sm font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={selectedIds.size === 0}
            onClick={handleCommitImport}
            className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-teal-600 px-5 text-sm font-semibold text-white hover:bg-teal-500 disabled:opacity-40"
          >
            <Check className="h-4 w-4" />
            <span>Import {selectedIds.size > 0 ? selectedIds.size : ''} Locally</span>
          </button>
        </div>
      </div>

      {showQrModal && (
        <QrScannerModal
          title="Scan 2FA or Google Authenticator QR"
          subtitle="Works with Google Authenticator multi-account export QR codes and standard 2FA QR codes."
          onScan={(txt) => {
            setShowQrModal(false);
            handleParse2FAText(txt);
          }}
          onClose={() => setShowQrModal(false)}
        />
      )}
    </div>
  );
};
