import { isWindowsNativeVault } from '../lib/windowsHello';
import {
  CheckCircle2,
  FlaskConical,
  HardDrive,
  KeyRound,
  Laptop,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Upload,
  XCircle,
} from 'lucide-react';
import React, { useEffect, useRef, useState } from 'react';
import {
  decryptPayload,
  deriveWrappingKeyFromPassphrase,
  deriveWrappingKeyFromRecovery,
  evaluatePassphraseStrength,
  generateMemorablePassphrase,
  isValidRecoveryKeyFormat,
  unwrapVaultKey,
  wrapVaultKey,
} from '../lib/crypto';
import { type SelfCheckItem, runVaultSelfCheckSuite } from '../lib/selfCheck';
import {
  checkPersistentStorage,
  isTauriDesktopApp,
  openTauriDataFolder,
  requestPersistentStorage,
  saveVaultEnvelope,
} from '../lib/storage';
import { parseEncryptedVaultBackup } from '../lib/sync';
import type { VaultEnvelope, VaultPayload } from '../types/vault';

interface ConfidenceAndAppsPanelProps {
  envelope: VaultEnvelope;
  payload: VaultPayload;
  vaultKey: CryptoKey;
  onUpdateVault: (nextPayload: VaultPayload, nextEnvelopeOverride?: VaultEnvelope) => Promise<void>;
}

export const ConfidenceAndAppsPanel: React.FC<ConfidenceAndAppsPanelProps> = ({
  envelope,
  payload,
  vaultKey,
  onUpdateVault,
}) => {
  // 1. Persistent Storage & Self-Check
  const [storagePersisted, setStoragePersisted] = useState<boolean | null>(null);
  const [selfChecks, setSelfChecks] = useState<SelfCheckItem[] | null>(null);
  const [runningSelfCheck, setRunningSelfCheck] = useState(false);

  // 2. Backup & Recovery Dry-Run Tester
  const dryRunFileRef = useRef<HTMLInputElement | null>(null);
  const [dryRunEnvelope, setDryRunEnvelope] = useState<VaultEnvelope | null>(null);
  const [dryRunFileName, setDryRunFileName] = useState<string>('Current Active Vault');
  const [dryRunMode, setDryRunMode] = useState<'passphrase' | 'recovery'>('recovery');
  const [dryRunSecret, setDryRunSecret] = useState('');
  const [dryRunBusy, setDryRunBusy] = useState(false);
  const [dryRunResult, setDryRunResult] = useState<{
    ok: boolean;
    message: string;
    counts?: { entries: number; totp: number; backupCodes: number };
  } | null>(null);

  // 3. Master Passphrase Changer
  const [currentPass, setCurrentPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [confirmNewPass, setConfirmNewPass] = useState('');
  const [passChangeBusy, setPassChangeBusy] = useState(false);
  const [passChangeStatus, setPassChangeStatus] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);

  useEffect(() => {
    checkPersistentStorage().then(setStoragePersisted);
  }, []);

  const handleRequestPersist = async () => {
    const granted = await requestPersistentStorage();
    setStoragePersisted(granted);
  };

  const handleRunSelfCheck = async () => {
    setRunningSelfCheck(true);
    try {
      const results = await runVaultSelfCheckSuite();
      setSelfChecks(results);
    } finally {
      setRunningSelfCheck(false);
    }
  };

  const handlePickDryRunFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setDryRunResult(null);
    try {
      const parsed = parseEncryptedVaultBackup(await file.text());
      setDryRunEnvelope(parsed);
      setDryRunFileName(file.name);
      setDryRunMode('passphrase');
    } catch (err) {
      setDryRunResult({
        ok: false,
        message: err instanceof Error ? err.message : 'Not a valid .subvault backup file.',
      });
    } finally {
      e.target.value = '';
    }
  };

  const handleExecuteDryRun = async (e: React.FormEvent) => {
    e.preventDefault();
    const target = dryRunEnvelope ?? envelope;
    if (!dryRunSecret.trim()) return;
    setDryRunBusy(true);
    setDryRunResult(null);

    try {
      let testKey: CryptoKey;
      if (dryRunMode === 'recovery') {
        if (!isValidRecoveryKeyFormat(dryRunSecret)) {
          throw new Error('Recovery Key format should start with SVRK- and contain 32 characters.');
        }
        const wrap = await deriveWrappingKeyFromRecovery(dryRunSecret, target.salt);
        testKey = await unwrapVaultKey(target.wrappedByRecovery, wrap);
      } else {
        const wrap = await deriveWrappingKeyFromPassphrase(
          dryRunSecret,
          target.salt,
          target.kdfIterations
        );
        testKey = await unwrapVaultKey(target.wrappedByPassphrase, wrap);
      }

      const decrypted = await decryptPayload(target.iv, target.ciphertext, testKey);
      const active = decrypted.entries.filter((item) => !item.deletedAt);
      const totpCount = active.filter((item) => Boolean(item.totp)).length;
      const backupCodeCount = active.reduce(
        (sum, item) => sum + item.backupCodes.filter((c) => !c.used).length,
        0
      );

      setDryRunResult({
        ok: true,
        message: `Verified cleanly against "${dryRunFileName}" without altering your live vault.`,
        counts: {
          entries: active.length,
          totp: totpCount,
          backupCodes: backupCodeCount,
        },
      });
      setDryRunSecret('');
    } catch (err) {
      setDryRunResult({
        ok: false,
        message:
          err instanceof Error && err.message.includes('SVRK-')
            ? err.message
            : 'Did not decrypt that file/vault. Check the passphrase or Recovery Key characters.',
      });
    } finally {
      setDryRunBusy(false);
    }
  };

  const handleChangeMasterPassphrase = async (e: React.FormEvent) => {
    e.preventDefault();
    setPassChangeStatus(null);
    if (!currentPass || !newPass) return;
    if (newPass.length < 8) {
      setPassChangeStatus({
        ok: false,
        message: 'New passphrase must be at least 8 characters long.',
      });
      return;
    }
    if (newPass !== confirmNewPass) {
      setPassChangeStatus({ ok: false, message: 'New passphrases do not match.' });
      return;
    }

    setPassChangeBusy(true);
    try {
      const currentWrap = await deriveWrappingKeyFromPassphrase(
        currentPass,
        envelope.salt,
        envelope.kdfIterations
      );
      await unwrapVaultKey(envelope.wrappedByPassphrase, currentWrap);

      const nextWrap = await deriveWrappingKeyFromPassphrase(
        newPass,
        envelope.salt,
        envelope.kdfIterations
      );
      const nextWrappedByPassphrase = await wrapVaultKey(vaultKey, nextWrap);

      const nextEnvelope: VaultEnvelope = {
        ...envelope,
        wrappedByPassphrase: nextWrappedByPassphrase,
        updatedAt: Date.now(),
      };
      await saveVaultEnvelope(nextEnvelope);
      await onUpdateVault(payload, nextEnvelope);

      setCurrentPass('');
      setNewPass('');
      setConfirmNewPass('');
      setPassChangeStatus({
        ok: true,
        message:
          'Master Passphrase updated. Biometrics and Recovery Key remain intact.',
      });
    } catch {
      setPassChangeStatus({
        ok: false,
        message: 'Current Master Passphrase did not match.',
      });
    } finally {
      setPassChangeBusy(false);
    }
  };

  const newPassStrength = evaluatePassphraseStrength(newPass);

  return (
    <div className="space-y-5">
      {/* 1. Confidence Checks & Persistent Storage Lock */}
      <div className="grid gap-5 lg:grid-cols-2">
        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111923]">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-900 dark:text-white">
            <HardDrive className="h-5 w-5 text-teal-500" />
            <span>Device Storage Lock &amp; Live Self-Check</span>
          </div>
          <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Verify that your browser protects local storage from cleanup and prove encryption and 2FA match real standards.
          </p>

          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 dark:border-slate-800 dark:bg-slate-900/60">
            <div>
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Browser Persistent Storage
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {storagePersisted === true
                  ? 'Locked & protected from automatic cleanup'
                  : 'Standard mode — click Lock Storage or install as Home Screen app'}
              </div>
            </div>
            {storagePersisted !== true && (
              <button
                type="button"
                onClick={handleRequestPersist}
                className="min-h-[38px] rounded-xl border border-teal-500/40 bg-teal-500/10 px-3 text-xs font-semibold text-teal-700 hover:bg-teal-500/20 dark:text-teal-300"
              >
                Lock Storage
              </button>
            )}
          </div>

          <div className="mt-4">
            <button
              type="button"
              disabled={runningSelfCheck}
              onClick={handleRunSelfCheck}
              className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-teal-600 px-4 text-sm font-semibold text-white hover:bg-teal-500 disabled:opacity-50"
            >
              <FlaskConical className="h-4 w-4" />
              <span>{runningSelfCheck ? 'Verifying...' : 'Run Crypto & RFC 2FA Self-Check'}</span>
            </button>
          </div>

          {selfChecks && (
            <div className="mt-4 divide-y divide-slate-100 rounded-xl border border-slate-200 bg-slate-50 px-3.5 dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900/60">
              {selfChecks.map((item) => (
                <div key={item.id} className="flex items-start gap-2.5 py-2.5">
                  {item.passed ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                  ) : (
                    <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
                  )}
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-slate-900 dark:text-white">
                      {item.name}
                    </div>
                    <div className="text-xs text-slate-600 dark:text-slate-400">{item.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* 2. Backup & Recovery Dry-Run Tester */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111923]">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-900 dark:text-white">
            <ShieldCheck className="h-5 w-5 text-teal-500" />
            <span>Backup &amp; Recovery Dry-Run Tester</span>
          </div>
          <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Test any downloaded <code className="font-mono">.subvault</code> backup or your printed Recovery Key right now—read-only, zero risk to your active vault.
          </p>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <input
              ref={dryRunFileRef}
              type="file"
              accept=".subvault,.json"
              onChange={handlePickDryRunFile}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => dryRunFileRef.current?.click()}
              className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-slate-300 px-3 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <Upload className="h-3.5 w-3.5 text-teal-500" />
              <span>Pick .subvault File</span>
            </button>
            {dryRunEnvelope && (
              <button
                type="button"
                onClick={() => {
                  setDryRunEnvelope(null);
                  setDryRunFileName('Current Active Vault');
                  setDryRunResult(null);
                }}
                className="text-xs font-medium text-teal-600 hover:underline dark:text-teal-400"
              >
                Use Current Vault
              </button>
            )}
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Target: {dryRunFileName}
            </span>
          </div>

          <div className="mt-3 grid grid-cols-2 gap-1 rounded-xl bg-slate-100 p-1 dark:bg-slate-900">
            <button
              type="button"
              onClick={() => setDryRunMode('recovery')}
              className={`min-h-[36px] rounded-lg text-xs font-semibold ${
                dryRunMode === 'recovery'
                  ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Test Recovery Key
            </button>
            <button
              type="button"
              onClick={() => setDryRunMode('passphrase')}
              className={`min-h-[36px] rounded-lg text-xs font-semibold ${
                dryRunMode === 'passphrase'
                  ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Test Passphrase
            </button>
          </div>

          <form onSubmit={handleExecuteDryRun} className="mt-3 flex gap-2">
            <input
              type={dryRunMode === 'passphrase' ? 'password' : 'text'}
              value={dryRunSecret}
              onChange={(e) => setDryRunSecret(e.target.value)}
              placeholder={
                dryRunMode === 'recovery' ? 'SVRK-XXXX-XXXX-...' : 'Master Passphrase...'
              }
              className="min-h-[44px] flex-1 rounded-xl border border-slate-300 bg-white px-3 font-mono text-xs text-slate-900 placeholder:font-sans focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />
            <button
              type="submit"
              disabled={dryRunBusy || !dryRunSecret.trim()}
              className="min-h-[44px] rounded-xl bg-teal-600 px-4 text-xs font-semibold text-white hover:bg-teal-500 disabled:opacity-40 whitespace-nowrap"
            >
              {dryRunBusy ? 'Testing...' : 'Verify'}
            </button>
          </form>

          {dryRunResult && (
            <div
              className={`mt-3 rounded-xl border px-3.5 py-2.5 text-xs ${
                dryRunResult.ok
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300'
              }`}
            >
              <div className="font-semibold">{dryRunResult.message}</div>
              {dryRunResult.counts && (
                <div className="mt-1 font-mono tabular-nums">
                  {dryRunResult.counts.entries} connections · {dryRunResult.counts.totp} 2FA tokens ·{' '}
                  {dryRunResult.counts.backupCodes} unused backup codes
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      {/* 3. Master Passphrase Changer & PC/iPhone App Launcher Guide */}
      <div className="grid gap-5 lg:grid-cols-2">
        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111923]">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-900 dark:text-white">
            <KeyRound className="h-5 w-5 text-teal-500" />
            <span>Change Master Passphrase</span>
          </div>
          <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Update your passphrase anytime without resetting your vault, biometrics, or trusted devices.
          </p>

          <form onSubmit={handleChangeMasterPassphrase} className="mt-4 space-y-3">
            <input
              type="password"
              value={currentPass}
              onChange={(e) => setCurrentPass(e.target.value)}
              placeholder="Current Master Passphrase"
              className="min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />
            <div>
              <div className="mb-1 flex justify-end">
                <button
                  type="button"
                  onClick={() => {
                    const generated = generateMemorablePassphrase();
                    setNewPass(generated);
                    setConfirmNewPass(generated);
                  }}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-teal-600 hover:underline dark:text-teal-400"
                >
                  <RefreshCw className="h-3 w-3" />
                  <span>Generate 9 words</span>
                </button>
              </div>
              <input
                type="text"
                value={newPass}
                onChange={(e) => setNewPass(e.target.value)}
                placeholder="New Master Passphrase"
                className="min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              />
              {newPass && (
                <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  Length: <span className="font-semibold">{newPassStrength.label}</span>
                </div>
              )}
            </div>
            <input
              type="text"
              value={confirmNewPass}
              onChange={(e) => setConfirmNewPass(e.target.value)}
              placeholder="Confirm New Passphrase"
              className="min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />

            {passChangeStatus && (
              <div
                className={`rounded-xl border px-3 py-2 text-xs ${
                  passChangeStatus.ok
                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                }`}
              >
                {passChangeStatus.message}
              </div>
            )}

            <button
              type="submit"
              disabled={passChangeBusy || !currentPass || !newPass}
              className="min-h-[44px] w-full rounded-xl bg-teal-600 px-4 text-sm font-semibold text-white hover:bg-teal-500 disabled:opacity-40"
            >
              {passChangeBusy ? 'Updating...' : 'Update Master Passphrase'}
            </button>
          </form>
        </section>

        {!isWindowsNativeVault() && <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111923]">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-900 dark:text-white">
            <Laptop className="h-5 w-5 text-teal-500" />
            <span>Run as Dedicated PC &amp; iPhone Apps</span>
          </div>
          <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Use the exact same encrypted vault as a standalone desktop window on Windows and a full-screen offline app on iPhone.
          </p>

          <div className="mt-4 space-y-3 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-900/60">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-white">
                  <Laptop className="h-4 w-4 text-teal-500" />
                  <span>
                    {isTauriDesktopApp()
                      ? 'Windows Rust App (Native Disk Storage Active)'
                      : 'Windows Rust .exe (~5 MB Builder Included)'}
                  </span>
                </div>
                {isTauriDesktopApp() && (
                  <button
                    type="button"
                    onClick={() => openTauriDataFolder()}
                    className="rounded-lg border border-teal-500/40 bg-teal-500/10 px-2.5 py-1 text-[11px] font-semibold text-teal-700 hover:bg-teal-500/20 dark:text-teal-300"
                  >
                    Open Vault Folder
                  </button>
                )}
              </div>
              <p className="mt-1">
                {isTauriDesktopApp()
                  ? 'Running in native Rust Tauri mode—your encrypted vault is written atomically as vault.subvault in AppData.'
                  : 'Download this project ZIP onto your Windows PC and double-click build-windows-app.bat to compile a tiny ~5 MB Rust Tauri Sub Vault.exe—or install the offline app in Edge/Chrome today.'}
              </p>
            </div>

            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-900/60">
              <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-white">
                <Smartphone className="h-4 w-4 text-teal-500" />
                <span>iPhone App (Home Screen + Native Xcode Config)</span>
              </div>
              <p className="mt-1">
                Open the Shared URL in iPhone Safari → tap <strong>Share → Add to Home Screen</strong>. Native Capacitor iOS config is also included in <code className="font-mono">APP_INSTALL_GUIDE.md</code> if building with Xcode on Mac.
              </p>
            </div>
          </div>
        </section>}
      </div>
    </div>
  );
};
