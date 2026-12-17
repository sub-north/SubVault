import { requireNoLegacyWindowsUnlock } from '../lib/windowsHelloLegacy';
import { useWindowsHello } from '../hooks/useWindowsHello';
import { unlockWindowsHello } from '../lib/windowsHello';
import {
  Eye,
  EyeOff,
  Fingerprint,
  HelpCircle,
  KeyRound,
  Lock,
  RefreshCw,
  Upload,
} from 'lucide-react';
import React, { useRef, useState } from 'react';
import {
  createNewVaultEnvelope,
  decryptPayload, encryptPayload,
  deriveWrappingKeyFromPassphrase,
  deriveWrappingKeyFromRecovery,
  evaluatePassphraseStrength,
  generateId,
  generateMemorablePassphrase,
  generateRecoveryKey,
  isValidRecoveryKeyFormat,
  unwrapVaultKey,
  wrapVaultKey,
} from '../lib/crypto';
import { saveVaultEnvelope } from '../lib/storage';
import { authenticateBackup, readBackup } from '../lib/backup';
import { commitRestore, isTauriDesktopApp } from '../lib/storage';
import { isWebAuthnAvailable, unlockWithBiometrics } from '../lib/webauthn';
import {
  DEFAULT_FOLDERS,
  type VaultEnvelope,
  type VaultPayload,
} from '../types/vault';
import { PWAInstallButton } from './PWAInstallButton';
import { QrScannerModal } from './QrScannerModal';
import { RecoveryKitModal } from './RecoveryKitModal';

interface VaultLockScreenProps {
  existingEnvelope: VaultEnvelope | null;
  onUnlocked: (
    envelope: VaultEnvelope,
    payload: VaultPayload,
    vaultKey: CryptoKey,
    freshRecoveryKey?: string
  ) => void;
  onRestoreEnvelope: (envelope: VaultEnvelope) => void;
  isDark: boolean;
  onToggleTheme: () => void;
}

function guessDefaultDeviceName(): string {
  const ua = navigator.userAgent;
  if (/iPhone/i.test(ua)) return 'My iPhone';
  if (/iPad/i.test(ua)) return 'My iPad';
  if (/Mac/i.test(ua)) return 'My Mac';
  if (/Windows/i.test(ua)) return 'My Windows PC';
  if (/Android/i.test(ua)) return 'My Android Phone';
  return 'My Device';
}

export const VaultLockScreen: React.FC<VaultLockScreenProps> = ({
  existingEnvelope,
  onUnlocked,
  onRestoreEnvelope,
  isDark,
  onToggleTheme,
}) => {
  const hello=useWindowsHello(existingEnvelope?.vaultId);
  const legacyQuickUnlock=!hello.native && !!existingEnvelope?.biometricConfig && isWebAuthnAvailable();
  const showQuickUnlock=hello.native ? hello.available && !!hello.saved : legacyQuickUnlock;
  const handleWindowsHelloUnlock=async()=>{
    if(!existingEnvelope || !hello.available || !hello.saved || busy)return;
    setError(null);setBusy(true);
    try {
      await requireNoLegacyWindowsUnlock(existingEnvelope);
      const key=await unlockWindowsHello(hello.saved);
      const payload=await decryptPayload(existingEnvelope.iv,existingEnvelope.ciphertext,key);
      if(payload.vaultId!==existingEnvelope.vaultId)throw new Error('Vault identity mismatch.');
      onUnlocked(existingEnvelope,payload,key);
    } catch {setError('Windows Hello could not unlock this vault. Use your Master Passphrase.');}
    finally {setBusy(false);}
  };
  // Setup state (when no vault exists locally yet)
  const [deviceName, setDeviceName] = useState(guessDefaultDeviceName);
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [memoryHint, setMemoryHint] = useState('');
  const [showSetupOptions, setShowSetupOptions] = useState(false);
  const [showPass, setShowPass] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Post-creation recovery kit preview before entering vault
  const [pendingSetup, setPendingSetup] = useState<{
    envelope: VaultEnvelope;
    payload: VaultPayload;
    vaultKey: CryptoKey;
    recoveryKey: string;
  } | null>(null);
  const [showKitModal, setShowKitModal] = useState(false);
  const [confirmedSavedKit, setConfirmedSavedKit] = useState(false);

  // Unlock state (returning user)
  const [unlockPass, setUnlockPass] = useState('');
  const [showHint, setShowHint] = useState(false);
  const [recoveryMode, setRecoveryMode] = useState(false);
  const [recoveryInput, setRecoveryInput] = useState('');
  const [newPassAfterRecovery, setNewPassAfterRecovery] = useState('');
  const [showRecoveryQrScanner, setShowRecoveryQrScanner] = useState(false);

  const backupInputRef = useRef<HTMLInputElement | null>(null);

  const strength = evaluatePassphraseStrength(passphrase);

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (passphrase.length < 8) {
      setError('Please choose a passphrase of at least 8 characters (or tap Generate 9 words).');
      return;
    }
    if (passphrase !== confirmPassphrase) {
      setError('Passphrases do not match yet.');
      return;
    }

    setBusy(true);
    try {
      const recoveryKey = generateRecoveryKey();
      const payload: VaultPayload = {
        schemaVersion: 1,
        vaultId: generateId(),
        deviceId: generateId(),
        deviceName: deviceName.trim() || 'My Device',
        folders: [...DEFAULT_FOLDERS],
        entries: [],
        trustedDevices: [],
        lastCheckInAt: Date.now(),
        checkInIntervalDays: 14,
        autoLockMinutes: 5,
      };

      const { envelope, vaultKey } = await createNewVaultEnvelope(
        payload,
        passphrase,
        recoveryKey,
        memoryHint
      );
      await saveVaultEnvelope(envelope);
      setPendingSetup({ envelope, payload, vaultKey, recoveryKey });
      setPassphrase('');
      setConfirmPassphrase('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create encrypted local vault.');
    } finally {
      setBusy(false);
    }
  };

  const handleUnlockWithPassphrase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!existingEnvelope || !unlockPass) return;
    setError(null);
    setBusy(true);
    try {
      const wrapKey = await deriveWrappingKeyFromPassphrase(
        unlockPass,
        existingEnvelope.salt,
        existingEnvelope.kdfIterations
      );
      const vaultKey = await unwrapVaultKey(existingEnvelope.wrappedByPassphrase, wrapKey);
      const payload = await decryptPayload(
        existingEnvelope.iv,
        existingEnvelope.ciphertext,
        vaultKey
      );
      setUnlockPass('');
      onUnlocked(existingEnvelope, payload, vaultKey);
    } catch {
      setError('Passphrase did not unlock this vault. Check spelling or use your memory hint.');
    } finally {
      setBusy(false);
    }
  };

  const handleBiometricUnlock = async () => {
    if (!existingEnvelope?.biometricConfig) return;
    setError(null);
    setBusy(true);
    try {
      const vaultKey = await unlockWithBiometrics(existingEnvelope.biometricConfig);
      const payload = await decryptPayload(
        existingEnvelope.iv,
        existingEnvelope.ciphertext,
        vaultKey
      );
      onUnlocked(existingEnvelope, payload, vaultKey);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Biometric unlock was cancelled or unavailable. Enter your Master Passphrase instead.'
      );
    } finally {
      setBusy(false);
    }
  };

  const handleRecoverWithKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!existingEnvelope) return;
    setError(null);
    if (!isValidRecoveryKeyFormat(recoveryInput)) {
      setError('Check your Recovery Key format (starts with SVRK- and has 32 letters/numbers).');
      return;
    }
    if (newPassAfterRecovery.length < 8) {
      setError('Choose a new Master Passphrase of at least 8 characters.');
      return;
    }

    setBusy(true);
    try {
      const recoveryWrap = await deriveWrappingKeyFromRecovery(recoveryInput, existingEnvelope.salt);
      const vaultKey = await unwrapVaultKey(existingEnvelope.wrappedByRecovery, recoveryWrap);
      const payload = await decryptPayload(
        existingEnvelope.iv,
        existingEnvelope.ciphertext,
        vaultKey
      );

      const newPassWrap = await deriveWrappingKeyFromPassphrase(
        newPassAfterRecovery,
        existingEnvelope.salt,
        existingEnvelope.kdfIterations
      );
      const newWrappedByPassphrase = await wrapVaultKey(vaultKey, newPassWrap);
      const updatedEnvelope: VaultEnvelope = {
        ...existingEnvelope,
        wrappedByPassphrase: newWrappedByPassphrase,
        updatedAt: Date.now(),
      };
      await saveVaultEnvelope(updatedEnvelope);
      setRecoveryInput('');
      setNewPassAfterRecovery('');
      setRecoveryMode(false);
      onUnlocked(updatedEnvelope, payload, vaultKey);
    } catch {
      setError('Recovery Key did not match this vault. Double-check each character.');
    } finally {
      setBusy(false);
    }
  };

  const [pendingRestore,setPendingRestore] = useState<VaultEnvelope | null>(null);
  const [restorePass,setRestorePass] = useState('');
  const handleBackupFileRestore = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || busy || existingEnvelope || pendingSetup || isTauriDesktopApp()) return;
    setError(null); setBusy(true); setRestorePass('');
    try { setPendingRestore(await readBackup(file)); }
    catch { setError('Invalid or oversized backup. Nothing was saved.'); }
    finally { setBusy(false); }
  };

  const verifyRestore = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingRestore || busy || !restorePass || existingEnvelope || pendingSetup) return;
    setBusy(true); setError(null);
    try {
      const b = pendingRestore;
      const wrap = await deriveWrappingKeyFromPassphrase(restorePass, b.salt, b.kdfIterations);
      const key = await unwrapVaultKey(b.wrappedByPassphrase, wrap);
      const verified = await authenticateBackup(b, key, b.vaultId);
      const encrypted = await encryptPayload({
        schemaVersion: 1, vaultId: b.vaultId, entries: verified.entries, folders: verified.folders,
        deviceId: generateId(), deviceName: guessDefaultDeviceName(), trustedDevices: [],
        checkInIntervalDays: 14, autoLockMinutes: 5, changesSinceBackup: 1,
      }, key);
      const next: VaultEnvelope = {
        format: 'sub-vault-v1', vaultId: b.vaultId, salt: b.salt, kdfIterations: b.kdfIterations,
        wrappedByPassphrase: { iv: b.wrappedByPassphrase.iv, ciphertext: b.wrappedByPassphrase.ciphertext },
        wrappedByRecovery: { iv: b.wrappedByRecovery.iv, ciphertext: b.wrappedByRecovery.ciphertext },
        ...encrypted, updatedAt: Date.now(),
      };
      await commitRestore(undefined, next);
      setPendingRestore(null); onRestoreEnvelope(next);
    } catch { setError('Could not verify the backup or a local vault already exists. Nothing replaced.'); }
    finally { setRestorePass(''); setBusy(false); }
  };

  return (
    <div className="vault-lock min-h-screen bg-slate-50 text-slate-900 dark:bg-[#100E15] dark:text-slate-100 flex flex-col">
      {/* Clean Top Bar */}
      <header className="flex items-center justify-between gap-4 border-b border-slate-200 px-5 py-4 dark:border-slate-800/80">
        <div className="flex items-center gap-2.5 text-lg font-semibold tracking-tight whitespace-nowrap shrink-0">
          <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-teal-500/15 text-teal-600 dark:text-teal-400">
            <img src="./subvault-brand.png" alt="" data-subvault-brand className="h-7 w-7 rounded-md object-contain" />
          </span>
          <span>Sub Vault</span>
        </div>

        <div className="flex items-center gap-2">
          {location.hostname !== 'vault.subvault-dev.invalid' && <PWAInstallButton compact />}
          <button
            type="button"
            onClick={onToggleTheme}
            className="min-h-[44px] rounded-xl border border-slate-200 px-3 text-xs font-medium text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            {isDark ? 'Light' : 'Dark'}
          </button>
        </div>
      </header>

      <main className="flex flex-1 items-center justify-center p-4 sm:p-8">
        <div className="w-full max-w-lg">
          {/* Step 2 of First Run: Save Printable Recovery Kit before entering vault */}
          {pendingRestore && !existingEnvelope ? (
            <form className="vault-lock-card space-y-3 rounded-xl p-4" onSubmit={verifyRestore}>
              <h1>Verify encrypted backup</h1>
              <p>Enter the original backup passphrase. Device trust and biometrics are not imported. Verify your recovery key afterwards.</p>
              {error && <p role="alert">{error}</p>}
              <input type="password" aria-label="Backup passphrase" autoComplete="off" required
                className="w-full rounded-lg p-3 dark:bg-[#100E15]" value={restorePass}
                onChange={e=>setRestorePass(e.target.value)} />
              <button type="submit" className="rounded-lg bg-purple-700 px-3 py-2 text-white" disabled={busy || !restorePass}>Verify and restore</button>
              <button type="button" className="ml-2" disabled={busy} onClick={()=>{setPendingRestore(null);setRestorePass('');setError(null);}}>Cancel</button>
            </form>
          ) : pendingSetup ? (
            <div className="vault-lock-card rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-[#191420] sm:p-8">
              <div className="flex items-center gap-3 text-teal-600 dark:text-teal-400">
                <KeyRound className="h-6 w-6" />
                <h1 className="text-xl font-semibold text-slate-900 dark:text-white">
                  Save Your Anti-Lockout Safety Net
                </h1>
              </div>
              <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Save this recovery key offline in case you forget your passphrase.
              </p>

              <div className="mt-5 rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-700 dark:bg-slate-900/70">
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  Your Emergency Recovery Key
                </div>
                <div className="mt-1.5 font-mono text-sm font-semibold tracking-wide text-slate-900 dark:text-teal-300 break-all">
                  {pendingSetup.recoveryKey}
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-3">
                <button
                  type="button"
                  onClick={() => setShowKitModal(true)}
                  className="min-h-[44px] flex-1 rounded-xl border border-teal-500/40 bg-teal-500/10 px-4 py-2.5 text-sm font-semibold text-teal-700 hover:bg-teal-500/20 dark:text-teal-300"
                >
                  Open Printable Recovery Kit
                </button>
              </div>

              <label className="mt-5 flex min-h-[44px] cursor-pointer items-center gap-3 rounded-xl border border-slate-200 px-3.5 py-2.5 text-sm text-slate-700 dark:border-slate-700 dark:text-slate-200">
                <input
                  type="checkbox"
                  checked={confirmedSavedKit}
                  onChange={(e) => setConfirmedSavedKit(e.target.checked)}
                  className="h-5 w-5 rounded border-slate-300 text-teal-600 focus:ring-teal-500"
                />
                <span>I printed, wrote down, or saved my Recovery Key offline</span>
              </label>

              <button
                type="button"
                disabled={!confirmedSavedKit}
                onClick={() =>
                  onUnlocked(
                    pendingSetup.envelope,
                    pendingSetup.payload,
                    pendingSetup.vaultKey,
                    pendingSetup.recoveryKey
                  )
                }
                className="mt-5 min-h-[48px] w-full rounded-xl bg-teal-600 px-4 py-3 text-sm font-semibold text-white transition-colors hover:bg-teal-500 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Enter My Local Vault
              </button>

              {showKitModal && (
                <RecoveryKitModal
                  vaultId={pendingSetup.payload.vaultId}
                  deviceName={pendingSetup.payload.deviceName}
                  recoveryKey={pendingSetup.recoveryKey}
                  memoryHint={pendingSetup.envelope.memoryHint}
                  onClose={() => setShowKitModal(false)}
                />
              )}
            </div>
          ) : existingEnvelope ? (
            /* Returning User: Calm Lock Screen */
            <div className="vault-lock-card rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-[#191420] sm:p-8">
              <div className="flex items-center gap-3">
                <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-teal-500/15 text-teal-600 dark:text-teal-400">
                  <Lock className="h-5 w-5" />
                </span>
                <div>
                  <h1 className="text-xl font-semibold text-slate-900 dark:text-white">
                    {recoveryMode ? 'Recover Local Vault' : 'Unlock Your Vault'}
                  </h1>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    100% encrypted on this device · Zero cloud connections
                  </p>
                </div>
              </div>

              {error && (
                <div role="alert" className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-700 dark:text-rose-300">
                  {error}
                </div>
              )}

              {!recoveryMode ? (
                <>
                  {showQuickUnlock && (
                    <div className="mt-5">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={hello.native ? handleWindowsHelloUnlock : handleBiometricUnlock}
                        className="flex min-h-[48px] w-full items-center justify-center gap-2.5 rounded-xl bg-teal-600 px-4 py-3 text-sm font-semibold text-white transition-colors hover:bg-teal-500 disabled:opacity-50"
                      >
                        <Fingerprint className="h-5 w-5" />
                        <span>{busy ? 'Verifying...' : (hello.native ? 'Unlock with Windows Hello' : 'Unlock with Face ID / Biometrics')}</span>
                      </button>
                      <div className="my-4 flex items-center gap-3 text-xs text-slate-400">
                        <span className="h-px flex-1 bg-slate-200 dark:bg-slate-700" />
                        <span>or enter Master Passphrase</span>
                        <span className="h-px flex-1 bg-slate-200 dark:bg-slate-700" />
                      </div>
                    </div>
                  )}

                  <form onSubmit={handleUnlockWithPassphrase} className="mt-4 space-y-4">
                    <div>
                      <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Master Passphrase
                      </label>
                      <div className="relative mt-1.5">
                        <input
                          type={showPass ? 'text' : 'password'}
                          value={unlockPass}
                          onChange={(e) => setUnlockPass(e.target.value)}
                          autoComplete="current-password"
                          placeholder="Type your passphrase..."
                          className="min-h-[48px] w-full rounded-xl border border-slate-300 bg-white pl-4 pr-12 text-base text-slate-900 placeholder:text-slate-400 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPass((v) => !v)}
                          className="absolute right-1.5 top-1/2 flex min-h-[40px] min-w-[40px] -translate-y-1/2 items-center justify-center rounded-lg text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200"
                          aria-label={showPass ? 'Hide passphrase' : 'Show passphrase'}
                        >
                          {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                        </button>
                      </div>
                    </div>

                    {existingEnvelope.memoryHint && (
                      <div>
                        <button
                          type="button"
                          onClick={() => setShowHint((v) => !v)}
                          className="inline-flex min-h-[36px] items-center gap-1.5 text-xs font-medium text-teal-600 hover:underline dark:text-teal-400"
                        >
                          <HelpCircle className="h-3.5 w-3.5" />
                          <span>{showHint ? 'Hide memory cue' : 'Need your memory cue?'}</span>
                        </button>
                        {showHint && (
                          <div className="mt-1.5 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-sm text-slate-700 dark:border-slate-700 dark:bg-slate-900/70 dark:text-slate-200">
                            {existingEnvelope.memoryHint}
                          </div>
                        )}
                      </div>
                    )}

                    <button
                      type="submit"
                      disabled={busy || !unlockPass}
                      className={`min-h-[48px] w-full rounded-xl px-4 py-3 text-sm font-semibold transition-colors disabled:opacity-40 ${
                        showQuickUnlock
                          ? 'border border-slate-300 bg-slate-100 text-slate-900 hover:bg-slate-200 dark:border-slate-700 dark:bg-slate-800 dark:text-white dark:hover:bg-slate-700'
                          : 'bg-teal-600 text-white hover:bg-teal-500'
                      }`}
                    >
                      {busy ? 'Decrypting Locally...' : 'Unlock Vault'}
                    </button>
                  </form>

                  <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
                    <button
                      type="button"
                      onClick={() => {
                        setError(null);
                        setRecoveryMode(true);
                      }}
                      className="min-h-[36px] font-medium text-slate-600 hover:text-teal-600 dark:text-slate-400 dark:hover:text-teal-400"
                    >
                      Forgot passphrase? Use Recovery Key
                    </button>
                    <button
                      type="button"
                      disabled={busy || isTauriDesktopApp()} onClick={() => backupInputRef.current?.click()}
                      className="min-h-[36px] font-medium text-slate-600 hover:text-teal-600 dark:text-slate-400 dark:hover:text-teal-400"
                    >
                      Load .subvault backup
                    </button>
                  </div>
                </>
              ) : (
                <form onSubmit={handleRecoverWithKey} className="vault-lock-form mt-5 space-y-4">
                  <div>
                    <div className="flex items-center justify-between">
                      <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Emergency Recovery Key
                      </label>
                      <button
                        type="button"
                        onClick={() => setShowRecoveryQrScanner(true)}
                        className="text-xs font-medium text-teal-600 hover:underline dark:text-teal-400"
                      >
                        Scan Recovery QR
                      </button>
                    </div>
                    <input
                      type="text"
                      value={recoveryInput}
                      onChange={(e) => setRecoveryInput(e.target.value)}
                      placeholder="SVRK-XXXX-XXXX-XXXX-..."
                      className="mt-1.5 min-h-[48px] w-full rounded-xl border border-slate-300 bg-white px-3.5 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                  </div>

                  <div>
                    <div className="flex items-center justify-between">
                      <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                        New Master Passphrase
                      </label>
                      <button
                        type="button"
                        onClick={() => setNewPassAfterRecovery(generateMemorablePassphrase())}
                        className="text-xs font-medium text-teal-600 hover:underline dark:text-teal-400"
                      >
                        Generate 9 words
                      </button>
                    </div>
                    <input
                      type="text"
                      value={newPassAfterRecovery}
                      onChange={(e) => setNewPassAfterRecovery(e.target.value)}
                      placeholder="Choose a new passphrase..."
                      className="mt-1.5 min-h-[48px] w-full rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                  </div>

                  <div className="flex gap-2.5">
                    <button
                      type="button"
                      onClick={() => {
                        setError(null);
                        setRecoveryMode(false);
                      }}
                      className="min-h-[48px] rounded-xl border border-slate-300 px-4 text-sm font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                    >
                      Back
                    </button>
                    <button
                      type="submit"
                      disabled={busy}
                      className="min-h-[48px] flex-1 rounded-xl bg-teal-600 px-4 text-sm font-semibold text-white hover:bg-teal-500 disabled:opacity-40"
                    >
                      {busy ? 'Recovering...' : 'Recover & Set New Passphrase'}
                    </button>
                  </div>
                </form>
              )}
            </div>
          ) : (
            /* First-Run Vault Creation */
            <div className="vault-lock-card rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-[#191420] sm:p-8">
              <div>
                <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white text-balance">
                  Create Your 100% Local Vault
                </h1>
                <p className="mt-1.5 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                  Encrypted on this device. No account or cloud.
                </p>
              </div>

              {error && (
                <div role="alert" className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-700 dark:text-rose-300">
                  {error}
                </div>
              )}

              {showSetupOptions ? (
  <div className="vault-setup-options space-y-3">

<div>
                  <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                    Name This Device
                  </label>
                  <input
                    type="text"
                    value={deviceName}
                    onChange={(e) => setDeviceName(e.target.value)}
                    placeholder="e.g. Jack's iPhone or Desktop PC"
                    className="mt-1.5 min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div><div>
                  <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                    Personal Memory Cue (Optional)
                  </label>
                  <input
                    type="text"
                    value={memoryHint}
                    onChange={(e) => setMemoryHint(e.target.value)}
                    placeholder="A reminder only you understand"
                    className="mt-1.5 min-h-[44px] w-full rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    Never put your actual password here—just a gentle nudge for your brain.
                  </p>
                </div>
    <button type="button" onClick={() => setShowSetupOptions(false)} className="w-full rounded-xl bg-teal-600 px-4 py-2 text-sm font-semibold text-white">Done</button>
  </div>
) : <form onSubmit={handleCreateVault} className="vault-lock-form mt-5 space-y-4">


                <div>
                  <div className="flex items-center justify-between gap-2">
                    <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                      Master Passphrase
                    </label>
                    <button
                      type="button"
                      onClick={() => {
                        const phrase = generateMemorablePassphrase();
                        setPassphrase(phrase);
                        setConfirmPassphrase(phrase);
                        setShowPass(true);
                      }}
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-teal-600 hover:underline dark:text-teal-400"
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      <span>Generate 9 words</span>
                    </button>
                  </div>
                  <div className="relative mt-1.5">
                    <input
                      type={showPass ? 'text' : 'password'}
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      autoComplete="new-password"
                      placeholder="Enter a unique passphrase"
                      className="min-h-[48px] w-full rounded-xl border border-slate-300 bg-white pl-3.5 pr-12 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPass((v) => !v)}
                      className="absolute right-1.5 top-1/2 flex min-h-[40px] min-w-[40px] -translate-y-1/2 items-center justify-center rounded-lg text-slate-500 hover:text-slate-700 dark:text-slate-400"
                      aria-label={showPass ? 'Hide passphrase' : 'Show passphrase'}
                    >
                      {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                  {passphrase && (
                    <div className="mt-2 flex items-center justify-between text-xs">
                      <span className="font-medium">
                        {strength.label}
                      </span>
                      <span className="text-slate-500 dark:text-slate-400">{strength.feedback}</span>
                    </div>
                  )}
                </div>

                <div>
                  <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                    Confirm Passphrase
                  </label>
                  <input
                    type={showPass ? 'text' : 'password'}
                    value={confirmPassphrase}
                    onChange={(e) => setConfirmPassphrase(e.target.value)}
                    autoComplete="new-password"
                    placeholder="Re-type to build muscle memory..."
                    className="mt-1.5 min-h-[48px] w-full rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>

                <button type="button" className="text-xs font-medium text-teal-700 dark:text-teal-300" onClick={() => setShowSetupOptions(true)}>Device name and memory cue</button>


                <button
                  type="submit"
                  disabled={busy}
                  className="min-h-[48px] w-full rounded-xl bg-teal-600 px-4 py-3 text-sm font-semibold text-white transition-colors hover:bg-teal-500 disabled:opacity-50"
                >
                  {busy ? 'Encrypting Local Vault...' : 'Create Encrypted Vault'}
                </button>
              </form>}

              <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-800">
                <button
                  type="button"
                  disabled={busy || isTauriDesktopApp()} onClick={() => backupInputRef.current?.click()}
                  className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-xl border border-slate-300 bg-slate-50 px-4 text-sm font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  <Upload className="h-4 w-4 text-teal-500" />
                  <span>Restore encrypted backup</span>
                </button>
              </div>
            </div>
          )}

          <input
            ref={backupInputRef}
            type="file"
            accept=".subvault,.json"
            onChange={handleBackupFileRestore}
            className="hidden"
          />

          {showRecoveryQrScanner && (
            <QrScannerModal
              title="Scan Recovery Kit QR"
              subtitle="Point your camera at the QR code on your printed Recovery Kit."
              onScan={(txt) => {
                setRecoveryInput(txt);
                setShowRecoveryQrScanner(false);
              }}
              onClose={() => setShowRecoveryQrScanner(false)}
            />
          )}
        </div>
      </main>
    </div>
  );
};
