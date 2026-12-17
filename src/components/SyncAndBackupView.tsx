import { authenticateBackup, readBackup } from '../lib/backup';
import { inspectLegacyWindowsUnlock, requireNoLegacyWindowsUnlock, revokeLegacyWindowsUnlock } from '../lib/windowsHelloLegacy';
import { useWindowsHello } from '../hooks/useWindowsHello';
import { enrollWindowsHello } from '../lib/windowsHello';
import { saveWindowsHelloRecord, removeWindowsHelloRecord } from '../lib/storage';
import {
  Check,
  CheckCircle2,
  Download,
  FileKey2,
  Fingerprint,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import React, { useEffect, useRef, useState } from 'react';
import {
  deriveWrappingKeyFromPassphrase,
  deriveWrappingKeyFromRecovery,
  encryptPayload,
  generateRecoveryKey,
  unwrapVaultKey,
  wrapVaultKey,
} from '../lib/crypto';
import {
  deleteBiometricLocalWrappingKey,
  commitRestore, previousRestore, isTauriDesktopApp,
  saveVaultEnvelope,
} from '../lib/storage';
import {
  downloadJsonFile,
} from '../lib/sync';
import { enrollBiometricUnlock, isWebAuthnAvailable } from '../lib/webauthn';
import type {
  VaultEnvelope,
  VaultPayload,
} from '../types/vault';
import { ConfidenceAndAppsPanel } from './ConfidenceAndAppsPanel';
import { PWAInstallButton } from './PWAInstallButton';
import { RecoveryKitModal } from './RecoveryKitModal';

interface SyncAndBackupViewProps {
  envelope: VaultEnvelope;
  payload: VaultPayload;
  vaultKey: CryptoKey;
  onUpdateVault: (nextPayload: VaultPayload, nextEnvelopeOverride?: VaultEnvelope) => Promise<void>;
  onReplaceEnvelope: (envelope: VaultEnvelope) => void;
  initialRecoveryKey?: string;
}

export const SyncAndBackupView: React.FC<SyncAndBackupViewProps> = ({
  envelope,
  payload,
  vaultKey,
  onUpdateVault,
  onReplaceEnvelope,
  initialRecoveryKey,
}) => {
  const [syncMessage, setSyncMessage] = useState<string | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);

  const backupRestoreRef = useRef<HTMLInputElement | null>(null);

  const hello=useWindowsHello(envelope.vaultId);
  const [helloBusy,setHelloBusy]=useState(false);
  const [legacy,setLegacy]=useState<'checking'|'clear'|'legacy'|'unassigned'>('checking');
  const [revokeLegacy,setRevokeLegacy]=useState(false);
  const [legacyPassphrase,setLegacyPassphrase]=useState('');
  useEffect(()=>{
    if(!hello.enabled)return;
    let active=true;
    setLegacy('checking');setRevokeLegacy(false);setLegacyPassphrase('');
    inspectLegacyWindowsUnlock(envelope).then(value=>{if(active)setLegacy(value);}).catch(()=>{if(active)setLegacy('unassigned');});
    return ()=>{active=false;};
  },[hello.enabled,envelope.vaultId,envelope.biometricConfig]);
  const handleLegacyRemoval=async(event:React.FormEvent)=>{
    event.preventDefault();
    if(helloBusy || legacy!=='legacy' || !legacyPassphrase)return;
    const pass=legacyPassphrase;
    setLegacyPassphrase('');setBioMessage(null);setHelloBusy(true);
    try {
      await revokeLegacyWindowsUnlock(envelope,pass);
      setLegacy('clear');setRevokeLegacy(false);
      setBioMessage('Old local unlock removed from this PC. Your vault backup and Master Passphrase are unchanged.');
    }catch{setBioMessage('The active vault or Master Passphrase could not be verified. No legacy unlock was removed.');}
    finally{setHelloBusy(false);}
  };
  const handleHello=async()=>{
    if(helloBusy)return;
    setBioMessage(null);setHelloBusy(true);
    try {
      if(hello.saved){
        await removeWindowsHelloRecord(envelope.vaultId);
        hello.setSaved({vaultId:envelope.vaultId});
        setBioMessage('Windows Hello turned off. Your Master Passphrase still works.');
      }else if(hello.available && legacy==='clear'){
        await requireNoLegacyWindowsUnlock(envelope);
        const record=await enrollWindowsHello(vaultKey,payload.deviceName);
        await requireNoLegacyWindowsUnlock(envelope);
        await saveWindowsHelloRecord(envelope.vaultId,record);
        hello.setSaved({vaultId:envelope.vaultId,record});
        setBioMessage('Windows Hello is on for this vault on this PC only.');
      }
    } catch(error) {
      const reason=error instanceof Error && error.message.endsWith('Use your Master Passphrase instead.') ? error.message : 'Windows Hello was cancelled, blocked, or unavailable. Use your Master Passphrase instead.';
      setBioMessage(reason);
    } finally {setHelloBusy(false);}
  };
  // Biometric, Memory Check-In, Recovery Kit
  const [bioMessage, setBioMessage] = useState<string | null>(null);
  const [checkInInput, setCheckInInput] = useState('');
  const [checkInStatus, setCheckInStatus] = useState<'idle' | 'ok' | 'fail'>('idle');
  const [hintEdit, setHintEdit] = useState(envelope.memoryHint ?? '');
  const [hintSaved, setHintSaved] = useState(false);
  const [activeRecoveryKey, setActiveRecoveryKey] = useState<string | null>(
    initialRecoveryKey ?? null
  );
  const [showRecoveryKit, setShowRecoveryKit] = useState(false);

  const handleEnrollBiometrics = async () => {
    setBioMessage(null);
    try {
      const bioConfig = await enrollBiometricUnlock(vaultKey, payload.deviceName);
      const nextEnvelope: VaultEnvelope = {
        ...envelope,
        biometricConfig: bioConfig,
        updatedAt: Date.now(),
      };
      await saveVaultEnvelope(nextEnvelope);
      await onUpdateVault(payload, nextEnvelope);
      setBioMessage(
        bioConfig.mode === 'prf'
          ? 'Hardware Face ID / Biometric unlock enabled.'
          : 'Biometric device unlock enabled for this device.'
      );
    } catch (err) {
      setBioMessage(
        err instanceof Error
          ? err.message
          : 'Biometric setup cancelled or blocked in embedded preview.'
      );
    }
  };

  const handleDisableBiometrics = async () => {
    await deleteBiometricLocalWrappingKey();
    const nextEnvelope: VaultEnvelope = {
      ...envelope,
      biometricConfig: undefined,
      updatedAt: Date.now(),
    };
    await saveVaultEnvelope(nextEnvelope);
    await onUpdateVault(payload, nextEnvelope);
    setBioMessage('Biometric unlock removed. Master Passphrase still unlocks your vault.');
  };

  const handlePassphraseCheckIn = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const wrapKey = await deriveWrappingKeyFromPassphrase(
        checkInInput,
        envelope.salt,
        envelope.kdfIterations
      );
      await unwrapVaultKey(envelope.wrappedByPassphrase, wrapKey);
      setCheckInStatus('ok');
      setCheckInInput('');
      await onUpdateVault({ ...payload, lastCheckInAt: Date.now() });
    } catch {
      setCheckInStatus('fail');
    }
  };

  const handleSaveMemoryHint = async () => {
    const nextEnvelope: VaultEnvelope = {
      ...envelope,
      memoryHint: hintEdit.trim() || undefined,
      updatedAt: Date.now(),
    };
    await saveVaultEnvelope(nextEnvelope);
    await onUpdateVault(payload, nextEnvelope);
    setHintSaved(true);
    window.setTimeout(() => setHintSaved(false), 2000);
  };

  const handleGenerateAndPrintRecoveryKit = async () => {
    if (activeRecoveryKey) {
      setShowRecoveryKit(true);
      return;
    }
    const freshKey = generateRecoveryKey();
    const recoveryWrap = await deriveWrappingKeyFromRecovery(freshKey, envelope.salt);
    const wrappedByRecovery = await wrapVaultKey(vaultKey, recoveryWrap);
    const nextEnvelope: VaultEnvelope = {
      ...envelope,
      wrappedByRecovery,
      updatedAt: Date.now(),
    };
    await saveVaultEnvelope(nextEnvelope);
    await onUpdateVault(payload, nextEnvelope);
    setActiveRecoveryKey(freshKey);
    setShowRecoveryKit(true);
  };

  const [canUndo,setCanUndo] = useState(false);
  const [restoring,setRestoring] = useState(false);
  const restoreActive = useRef(false);
  useEffect(() => {
    let active = true;
    restoreActive.current = true;
    setCanUndo(false);
    previousRestore().then(b => {
      if (active) setCanUndo(!!b && b.vaultId === envelope.vaultId);
    }).catch(() => {});
    return () => { active = false; restoreActive.current = false; };
  }, [envelope]);

  const handleDownloadFullBackup = () => {
    if (hello.native) return;
    setSyncError(null);
    downloadJsonFile('SubVault-Backup-' + new Date().toISOString().slice(0,10) + '.subvault', envelope);
    setSyncMessage('Download requested, not verified. Check the saved file before relying on it.');
  };

  const restoreBackup = async (file?: File) => {
    if (restoring || isTauriDesktopApp()) return;
    setRestoring(true); setSyncError(null); setSyncMessage(null);
    try {
      const source = file ? await readBackup(file) : await previousRestore();
      if (!source) throw new Error();
      const verified = await authenticateBackup(source, vaultKey, envelope.vaultId);
      if (!restoreActive.current || !window.confirm(file
        ? 'Replace entries and folders with this verified backup? Unlock again to undo before your next edit.'
        : 'Undo the last restore and return to your previous entries?')) return;
      // Only entries and folders travel. Never roll back keys, device trust or local lock policy.
      const next = file ? { ...envelope, ...await encryptPayload({
        ...payload, entries: verified.entries, folders: verified.folders,
        changesSinceBackup: (payload.changesSinceBackup ?? 0) + 1,
      }, vaultKey), updatedAt: Date.now() } : source;
      if (!restoreActive.current) return;
      await commitRestore(envelope, next, !file);
      onReplaceEnvelope(next);
    } catch {
      setSyncError('Restore cancelled. Use a valid backup of this unlocked vault and check local storage.');
    } finally { setRestoring(false); }
  };

  const handleRestoreFullBackup = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (file) void restoreBackup(file);
  };

  return (
    <div className={hello.native ? "vault-action-hub" : "mx-auto w-full max-w-5xl space-y-6"}>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            {hello.native ? 'Backups & settings' : 'Biometrics & Backups'}
          </h1>
          <p className="vault-action-intro mt-1 text-sm text-slate-600 dark:text-slate-400">
            Manage local access and encrypted backups.
          </p>
        </div>
        {!hello.native && <PWAInstallButton />}
      </div>

      {syncMessage && (
        <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-700 dark:text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{syncMessage}</span>
        </div>
      )}

      {syncError && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-700 dark:text-rose-300">
          {syncError}
        </div>
      )}

      <p role="status" className="text-xs text-slate-500 dark:text-slate-300">
        Device sync unavailable in this build. Wi-Fi pairing and sync files are disabled.
      </p>
      <ActionSection native={hello.native} label="Auto-lock & memory">
      <div className="grid gap-5 lg:grid-cols-2">
        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#1E293B]">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-900 dark:text-white">
            <Fingerprint className="h-5 w-5 text-teal-500" />
            <span>{hello.native ? (hello.enabled ? 'Windows Hello & Auto-Lock' : 'Auto-Lock') : 'Biometric Unlock & Auto-Lock'}</span>
          </div>
          <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Use Face ID, Touch ID, or Windows Hello for daily convenience without weakening your Master Passphrase.
          </p>

          {bioMessage && (
            <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
              {bioMessage}
            </div>
          )}

          <div className="mt-4 flex flex-wrap items-center gap-3">
            {hello.native ? (hello.enabled ? (
              <div className="space-y-2">
                <button type="button" disabled={helloBusy || (!hello.saved && (!hello.available || legacy!=='clear'))} onClick={handleHello}
                  className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-teal-600 px-4 text-sm font-semibold text-white disabled:opacity-40">
                  <Fingerprint className="h-4 w-4" />
                  {helloBusy ? 'Waiting for Windows…' : hello.saved ? 'Turn off Windows Hello' : 'Set up Windows Hello'}
                </button>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {hello.available ? 'Optional on this PC. Use the Windows prompt. Keep your Master Passphrase.' : 'Windows Hello wasn’t detected here. Your Master Passphrase still works.'}
                </p>
                {legacy==='legacy' && !revokeLegacy && (
                  <button type="button" disabled={helloBusy} onClick={()=>setRevokeLegacy(true)} className="text-sm text-teal-700 underline dark:text-teal-300">Remove old local unlock</button>
                )}
                {legacy==='legacy' && revokeLegacy && (
                  <form onSubmit={handleLegacyRemoval} className="space-y-2">
                    <label className="block text-xs" htmlFor="legacy-master">Confirm your Master Passphrase to remove the old unlock on this PC only</label>
                    <input id="legacy-master" type="password" autoComplete="current-password" value={legacyPassphrase} onChange={event=>setLegacyPassphrase(event.target.value)} className="w-full rounded-lg border px-2 py-1 text-sm"/>
                    <button type="submit" disabled={helloBusy || !legacyPassphrase} className="mr-3 text-sm text-teal-700 underline dark:text-teal-300">Confirm removal</button>
                    <button type="button" disabled={helloBusy} onClick={()=>{setLegacyPassphrase('');setRevokeLegacy(false);}} className="text-sm underline">Cancel</button>
                  </form>
                )}
                {legacy==='unassigned' && (
                  <p role="status" className="text-xs">An older local unlock could not be matched to this vault. Windows Hello setup is blocked; use your Master Passphrase.</p>
                )}
              </div>
            ) : null) : envelope.biometricConfig ? (
              <>
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
                  <ShieldCheck className="h-4 w-4" />
                  <span>Biometric unlock active on this device</span>
                </span>
                <button
                  type="button"
                  onClick={handleDisableBiometrics}
                  className="min-h-[40px] rounded-xl border border-rose-500/30 px-3 text-xs font-medium text-rose-600 hover:bg-rose-500/10 dark:text-rose-400"
                >
                  Disable Biometrics
                </button>
              </>
            ) : (
              <button
                type="button"
                disabled={!isWebAuthnAvailable()}
                onClick={handleEnrollBiometrics}
                className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-teal-600 px-4 text-sm font-semibold text-white hover:bg-teal-500 disabled:opacity-40"
              >
                <Fingerprint className="h-4 w-4" />
                <span>Enable Face ID / Biometrics</span>
              </button>
            )}
          </div>

          <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-800">
            <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
              Auto-Lock When Idle
            </label>
            <div className="mt-2 flex flex-wrap gap-2">
              {[2, 5, 15, 0].map((mins) => (
                <button
                  key={mins}
                  type="button"
                  onClick={() => onUpdateVault({ ...payload, autoLockMinutes: mins })}
                  className={`min-h-[38px] rounded-xl px-3 text-xs font-medium transition-colors ${
                    payload.autoLockMinutes === mins
                      ? 'bg-teal-600 text-white'
                      : 'border border-slate-300 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'
                  }`}
                >
                  {mins === 0 ? 'Manual Only' : `${mins} min`}
                </button>
              ))}
            </div>
          </div>
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#1E293B]">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-900 dark:text-white">
            <RefreshCw className="h-5 w-5 text-teal-500" />
            <span>Memory Check-In &amp; Personal Cue</span>
          </div>
          <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Practice typing your Master Passphrase safely while already unlocked so biometric convenience never makes you forget it.
          </p>

          <form onSubmit={handlePassphraseCheckIn} className="mt-3 flex gap-2">
            <input
              type="password"
              value={checkInInput}
              onChange={(e) => {
                setCheckInInput(e.target.value);
                setCheckInStatus('idle');
              }}
              placeholder="Practice Master Passphrase..."
              className="min-h-[44px] flex-1 rounded-xl border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />
            <button
              type="submit"
              disabled={!checkInInput}
              className="min-h-[44px] rounded-xl bg-teal-600 px-4 text-xs font-semibold text-white hover:bg-teal-500 disabled:opacity-40"
            >
              Check
            </button>
          </form>
          {checkInStatus === 'ok' && (
            <p className="mt-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
              Spot on! Memory check-in logged for today.
            </p>
          )}
          {checkInStatus === 'fail' && (
            <p className="mt-1.5 text-xs font-medium text-rose-600 dark:text-rose-400">
              Not quite—no worries, you&apos;re still unlocked! Check your cue or print a fresh Recovery Kit.
            </p>
          )}

          <div className="mt-4 border-t border-slate-200 pt-4 dark:border-slate-800">
            <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
              Personal Memory Cue (Shown only if you ask on Lock Screen)
            </label>
            <div className="mt-1.5 flex gap-2">
              <input
                type="text"
                value={hintEdit}
                onChange={(e) => setHintEdit(e.target.value)}
                placeholder="Optional personal story reminder..."
                className="min-h-[44px] flex-1 rounded-xl border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              />
              <button
                type="button"
                onClick={handleSaveMemoryHint}
                className="min-h-[44px] rounded-xl border border-slate-300 px-4 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                {hintSaved ? 'Saved' : 'Save Cue'}
              </button>
            </div>
          </div>
        </section>
      </div>

      </ActionSection>
      <ActionSection native={hello.native} label="Backup & recovery">
      <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#1E293B]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-900 dark:text-white">
            <FileKey2 className="h-5 w-5 text-teal-500" />
            <span>Local-Only Backups &amp; Printable Recovery Kit</span>
          </div>
          {(payload.changesSinceBackup ?? 0) > 0 && (
            <span className="text-xs font-semibold text-amber-600 dark:text-amber-400 tabular-nums">
              {payload.changesSinceBackup} unsaved-to-file{' '}
              {payload.changesSinceBackup === 1 ? 'change' : 'changes'} since last .subvault backup
            </span>
          )}
        </div>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          {payload.lastBackupAt
            ? `Previous backup request (unverified): ${new Date(payload.lastBackupAt).toLocaleString()}`
            : 'No local backup file exported yet—download one to keep on a USB drive or iPhone Files.'}
        </p>

        <div className="mt-4 flex flex-wrap gap-3">
          <button
            type="button"
            disabled={hello.native} onClick={handleDownloadFullBackup}
            className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-teal-600 px-4 text-sm font-semibold text-white hover:bg-teal-500"
          >
            <Download className="h-4 w-4" />
            <span>Download Encrypted .subvault Backup{hello.native ? ' (unavailable in this app)' : ''}</span>
          </button>

          {canUndo && <button type="button" disabled={restoring} onClick={() => void restoreBackup()}>Undo last restore</button>}
          <input
            ref={backupRestoreRef}
            type="file"
            accept=".subvault,.json"
            onChange={handleRestoreFullBackup}
            className="hidden"
          />
          <button
            type="button"
            disabled={restoring || isTauriDesktopApp()} onClick={() => backupRestoreRef.current?.click()}
            className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-slate-300 px-4 text-sm font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Upload className="h-4 w-4 text-teal-500" />
            <span>Restore .subvault Backup</span>
          </button>

          <button
            type="button"
            onClick={handleGenerateAndPrintRecoveryKit}
            className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-slate-300 px-4 text-sm font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <KeyRound className="h-4 w-4 text-teal-500" />
            <span>
              {activeRecoveryKey ? 'Open Printable Recovery Kit' : 'Rotate & Print Recovery Kit'}
            </span>
          </button>
        </div>
      </section>

      </ActionSection>
      <ActionSection native={hello.native} label="Vault settings">
      <ConfidenceAndAppsPanel
        envelope={envelope}
        payload={payload}
        vaultKey={vaultKey}
        onUpdateVault={onUpdateVault}
      />

      </ActionSection>
      {showRecoveryKit && activeRecoveryKey && (
        <RecoveryKitModal
          vaultId={payload.vaultId}
          deviceName={payload.deviceName}
          recoveryKey={activeRecoveryKey}
          memoryHint={envelope.memoryHint}
          onClose={() => setShowRecoveryKit(false)}
        />
      )}
    </div>
  );
};

const ActionSection = ({ native, label, children }: { native: boolean; label: string; children: React.ReactNode }) =>
  native ? (
    <details name="vault-sync-actions" className="vault-action">
      <summary>{label}</summary>
      <div className="vault-action-content">{children}</div>
    </details>
  ) : <>{children}</>;