import { Check, Copy, Printer, ShieldAlert, X } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { generateQrDataUrl } from '../lib/qrUtils';

interface RecoveryKitModalProps {
  vaultId: string;
  deviceName: string;
  recoveryKey: string;
  memoryHint?: string;
  onClose: () => void;
}

export const RecoveryKitModal: React.FC<RecoveryKitModalProps> = ({
  vaultId,
  deviceName,
  recoveryKey,
  memoryHint,
  onClose,
}) => {
  const [qrUrl, setQrUrl] = useState<string>('');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    generateQrDataUrl(recoveryKey, '#0F172A', '#FFFFFF').then((url) => {
      if (active) setQrUrl(url);
    });
    return () => {
      active = false;
    };
  }, [recoveryKey]);

  const handleCopy = async () => {
    await navigator.clipboard.writeText(recoveryKey);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/75 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="Printable Emergency Recovery Kit"
    >
      <div className="my-auto w-full max-w-2xl rounded-2xl border border-slate-200 bg-white p-6 text-slate-900 shadow-2xl dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100">
        <div className="no-print flex items-start justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800">
          <div>
            <h2 className="text-xl font-semibold">Emergency Recovery Kit</h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Print or save this sheet safely offline. If you ever forget your Master Passphrase, this key unlocks your local vault.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
            aria-label="Close recovery kit"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Printable Sheet Content */}
        <div className="mt-5 rounded-xl border border-slate-300 bg-white p-6 text-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4">
            <div>
              <p className="text-xs font-semibold tracking-wide text-teal-700">SUB VAULT · LOCAL RECOVERY KIT</p>
              <h3 className="mt-1 text-2xl font-bold text-slate-900">Offline Access Safety Sheet</h3>
            </div>
            <div className="text-right font-mono text-xs text-slate-600">
              <div>Device: {deviceName}</div>
              <div>Vault ID: {vaultId.slice(0, 8)}</div>
              <div>Created: {new Date().toLocaleDateString()}</div>
            </div>
          </div>

          <div className="mt-5 grid gap-6 sm:grid-cols-[1fr_auto] sm:items-center">
            <div>
              <div className="text-xs font-semibold text-slate-600">
                Emergency Recovery Key (keep offline, never share online)
              </div>
              <div className="mt-2 rounded-xl border border-slate-300 bg-slate-50 p-4 font-mono text-base font-semibold tracking-wider text-slate-900 break-all">
                {recoveryKey}
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-600">
                Sub Vault stores zero data on any server. Nobody can reset your passphrase for you. Store this sheet in a drawer, wallet safe, or trusted lockbox.
              </p>
            </div>
            {qrUrl && (
              <div className="flex flex-col items-center rounded-xl border border-slate-200 bg-white p-2">
                <img src={qrUrl} alt="Recovery Key QR code" className="h-32 w-32" />
                <span className="mt-1 font-mono text-[10px] text-slate-500">Scan to recover</span>
              </div>
            )}
          </div>

          <div className="mt-6 grid gap-4 border-t border-slate-200 pt-5 sm:grid-cols-2">
            <div>
              <div className="text-xs font-semibold text-slate-700">My Passphrase Memory Cue</div>
              <div className="mt-1.5 min-h-[52px] rounded-lg border border-dashed border-slate-300 p-2.5 text-sm text-slate-700">
                {memoryHint ? memoryHint : 'Write a personal reminder only you understand...'}
              </div>
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-700">Where My Local Backups Live</div>
              <div className="mt-1.5 min-h-[52px] rounded-lg border border-dashed border-slate-300 p-2.5 text-xs text-slate-500">
                e.g. USB stick in desk drawer / iPhone Files / PC Documents
              </div>
            </div>
          </div>
        </div>

        <div className="no-print mt-5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs text-amber-700 dark:text-amber-300">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span>Do not store this recovery key in plain cloud notes.</span>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-slate-300 bg-slate-50 px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
            >
              {copied ? <Check className="h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
              <span>{copied ? 'Copied' : 'Copy Key'}</span>
            </button>
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-teal-600 px-4 py-2 text-sm font-semibold text-white hover:bg-teal-500"
            >
              <Printer className="h-4 w-4" />
              <span>Print / Save PDF</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
