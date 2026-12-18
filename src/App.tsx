import {
  ArrowLeft,
  ArrowLeftRight,
  Folder,
  KeyRound,
  Lock,
  Moon,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Star,
  Sun,
  Trash2,
  Upload,
  WifiOff,
} from 'lucide-react';
import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { selectAutofill, type FillLogin } from './lib/autofill';
import { AuthenticatorView } from './components/AuthenticatorView';
import { EntryDetailPanel } from './components/EntryDetailPanel';
import { EntryEditorModal } from './components/EntryEditorModal';
import { ImportModal } from './components/ImportModal';
import { PWAInstallButton } from './components/PWAInstallButton';
import { SyncAndBackupView } from './components/SyncAndBackupView';
import { VaultLockScreen } from './components/VaultLockScreen';
import { useOnlineStatus } from './hooks/useOnlineStatus';
import { encryptPayload } from './lib/crypto';
import {
  loadVaultEnvelope,
  requestPersistentStorage,
  saveVaultEnvelope,
} from './lib/storage';
import type {
  BackupCodeItem,
  VaultEnvelope,
  VaultEntry,
  VaultPayload,
} from './types/vault';

type ActiveTab = 'vault' | '2fa' | 'sync';
type FolderFilter =
  | { kind: 'all' }
  | { kind: 'favorites' }
  | { kind: 'has2fa' }
  | { kind: 'needsBackupCodes' }
  | { kind: 'trash' }
  | { kind: 'folder'; name: string };

export default function App() {
  const isOnline = useOnlineStatus();

  const [booting, setBooting] = useState(true);
  const [envelope, setEnvelope] = useState<VaultEnvelope | null>(null);
  const [payload, setPayload] = useState<VaultPayload | null>(null);
  const [vaultKey, setVaultKey] = useState<CryptoKey | null>(null);
  const [freshRecoveryKey, setFreshRecoveryKey] = useState<string | undefined>(undefined);

  const [isDark, setIsDark] = useState<boolean>(() => {
    const saved = localStorage.getItem('subvault-theme');
    return saved !== 'light';
  });

  type GlassTint = 'neutral' | 'slate' | 'graphite' | 'ice';
  const TINT_OPTIONS: { id: GlassTint; label: string }[] = [
    { id: 'neutral', label: 'Neutral Gray' },
    { id: 'slate', label: 'Slate Blue' },
    { id: 'graphite', label: 'Graphite' },
    { id: 'ice', label: 'Ice Mist' },
  ];
  const [glassTint, setGlassTint] = useState<GlassTint>(() => {
    const saved = localStorage.getItem('subvault-tint');
    if (saved === 'neutral' || saved === 'slate' || saved === 'graphite' || saved === 'ice') return saved;
    return 'neutral';
  });

  const cycleGlassTint = () => {
    const idx = TINT_OPTIONS.findIndex((t) => t.id === glassTint);
    const next = TINT_OPTIONS[(idx + 1) % TINT_OPTIONS.length].id;
    setGlassTint(next);
    if (next === 'ice') setIsDark(false);
    else setIsDark(true);
  };

  const [activeTab, setActiveTab] = useState<ActiveTab>('vault');
  const [filter, setFilter] = useState<FolderFilter>({ kind: 'all' });
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
  const [mobileShowDetail, setMobileShowDetail] = useState(false);

  const [editorEntry, setEditorEntry] = useState<VaultEntry | null | 'new'>(null);
  const [importModalTab, setImportModalTab] = useState<'passwords' | '2fa' | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    root.setAttribute('data-tint', glassTint);
    localStorage.setItem('subvault-tint', glassTint);
    if (isDark) {
      root.classList.add('dark');
      localStorage.setItem('subvault-theme', 'dark');
    } else {
      root.classList.remove('dark');
      localStorage.setItem('subvault-theme', 'light');
    }
  }, [isDark, glassTint]);

  useEffect(() => {
    let active = true;
    loadVaultEnvelope()
      .then((env) => {
        if (active) {
          setEnvelope(env ?? null);
          setBooting(false);
        }
      })
      .catch(() => {
        if (active) setBooting(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const autofillSnapshot = useRef<VaultPayload | null>(null);
  useLayoutEffect(() => { autofillSnapshot.current = vaultKey ? payload : null; }, [payload, vaultKey]);
  useEffect(() => {
    const native = window as Window & { chrome?: { webview?: unknown }; __subVaultAutofillLookup?: (origin: string) => FillLogin | null };
    if (location.origin !== 'https://vault.subvault-dev.invalid' || !native.chrome?.webview) return;
    const lookup = (origin: string) => selectAutofill(autofillSnapshot.current?.entries ?? null, origin);
    Object.defineProperty(native, '__subVaultAutofillLookup', { value: lookup, configurable: true });
    return () => { if (native.__subVaultAutofillLookup === lookup) delete native.__subVaultAutofillLookup; };
  }, []);

  const handleLockVault = useCallback(() => {
    autofillSnapshot.current = null;
    setPayload(null);
    setVaultKey(null);
    setFreshRecoveryKey(undefined);
    setSelectedEntryId(null);
    setMobileShowDetail(false);
    setEditorEntry(null);
    setImportModalTab(null);
  }, []);

  // Auto-lock on inactivity when vault is unlocked
  useEffect(() => {
    if (!payload || !vaultKey || !payload.autoLockMinutes) return;
    const timeoutMs = payload.autoLockMinutes * 60_000;
    let timer = window.setTimeout(handleLockVault, timeoutMs);

    const reset = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(handleLockVault, timeoutMs);
    };

    const events = ['mousedown', 'keydown', 'touchstart', 'scroll'] as const;
    events.forEach((ev) => window.addEventListener(ev, reset, { passive: true }));
    return () => {
      window.clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, reset));
    };
  }, [payload, vaultKey, handleLockVault]);

  const persistVaultChange = useCallback(
    async (nextPayload: VaultPayload, nextEnvelopeOverride?: VaultEnvelope) => {
      if (!vaultKey) return;
      const baseEnvelope = nextEnvelopeOverride ?? envelope;
      if (!baseEnvelope) return;

      const encrypted = await encryptPayload(nextPayload, vaultKey);
      const updatedEnvelope: VaultEnvelope = {
        ...baseEnvelope,
        iv: encrypted.iv,
        ciphertext: encrypted.ciphertext,
        updatedAt: Date.now(),
      };
      await saveVaultEnvelope(updatedEnvelope);
      setPayload(nextPayload);
      setEnvelope(updatedEnvelope);
    },
    [envelope, vaultKey]
  );

  const activeEntries = useMemo(
    () => (payload?.entries ?? []).filter((e) => !e.deletedAt),
    [payload]
  );

  const trashedEntries = useMemo(
    () => (payload?.entries ?? []).filter((e) => Boolean(e.deletedAt)),
    [payload]
  );

  const needsBackupCodesCount = useMemo(
    () =>
      activeEntries.filter(
        (e) => Boolean(e.totp) && e.backupCodes.filter((b) => !b.used).length === 0
      ).length,
    [activeEntries]
  );

  const filteredEntries = useMemo(() => {
    const base =
      filter.kind === 'trash'
        ? trashedEntries
        : activeEntries.filter((e) => {
            if (filter.kind === 'favorites') return e.favorite;
            if (filter.kind === 'has2fa') return Boolean(e.totp);
            if (filter.kind === 'needsBackupCodes') {
              return Boolean(e.totp) && e.backupCodes.filter((b) => !b.used).length === 0;
            }
            if (filter.kind === 'folder') return (e.folder || 'Personal') === filter.name;
            return true;
          });

    const q = searchQuery.trim().toLowerCase();
    const searched = q
      ? base.filter(
          (e) =>
            e.title.toLowerCase().includes(q) ||
            e.username.toLowerCase().includes(q) ||
            e.url.toLowerCase().includes(q) ||
            e.folder.toLowerCase().includes(q)
        )
      : base;

    return [...searched].sort((a, b) => {
      if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
      return a.title.localeCompare(b.title);
    });
  }, [activeEntries, trashedEntries, filter, searchQuery]);

  const selectedEntry = useMemo(
    () => (payload?.entries ?? []).find((e) => e.id === selectedEntryId) ?? filteredEntries[0] ?? null,
    [payload, selectedEntryId, filteredEntries]
  );

  const handleSaveEntry = async (saved: VaultEntry) => {
    if (!payload) return;
    const exists = payload.entries.some((e) => e.id === saved.id);
    const entries = exists
      ? payload.entries.map((e) => (e.id === saved.id ? saved : e))
      : [saved, ...payload.entries];
    const folders = payload.folders.includes(saved.folder)
      ? payload.folders
      : [...payload.folders, saved.folder];
    await persistVaultChange({
      ...payload,
      entries,
      folders,
      changesSinceBackup: (payload.changesSinceBackup ?? 0) + 1,
    });
    setSelectedEntryId(saved.id);
    setEditorEntry(null);
  };

  const handleDeleteEntry = async (entry: VaultEntry) => {
    if (!payload) return;
    const now = Date.now();
    const entries = entry.deletedAt
      ? payload.entries.filter((e) => e.id !== entry.id)
      : payload.entries.map((e) =>
          e.id === entry.id ? { ...e, deletedAt: now, updatedAt: now } : e
        );
    await persistVaultChange({
      ...payload,
      entries,
      changesSinceBackup: (payload.changesSinceBackup ?? 0) + 1,
    });
    if (selectedEntryId === entry.id) {
      setSelectedEntryId(null);
      setMobileShowDetail(false);
    }
  };

  const handleRestoreEntry = async (entry: VaultEntry) => {
    if (!payload) return;
    const entries = payload.entries.map((e) =>
      e.id === entry.id ? { ...e, deletedAt: undefined, updatedAt: Date.now() } : e
    );
    await persistVaultChange({
      ...payload,
      entries,
      changesSinceBackup: (payload.changesSinceBackup ?? 0) + 1,
    });
  };

  const handleToggleFavorite = async (entry: VaultEntry) => {
    if (!payload) return;
    const entries = payload.entries.map((e) =>
      e.id === entry.id ? { ...e, favorite: !e.favorite, updatedAt: Date.now() } : e
    );
    await persistVaultChange({
      ...payload,
      entries,
      changesSinceBackup: (payload.changesSinceBackup ?? 0) + 1,
    });
  };

  const handleUpdateBackupCodes = async (entryId: string, backupCodes: BackupCodeItem[]) => {
    if (!payload) return;
    const entries = payload.entries.map((e) =>
      e.id === entryId ? { ...e, backupCodes, updatedAt: Date.now() } : e
    );
    await persistVaultChange({
      ...payload,
      entries,
      changesSinceBackup: (payload.changesSinceBackup ?? 0) + 1,
    });
  };

  const handleImportEntries = async (imported: VaultEntry[]) => {
    if (!payload) return;
    const folderSet = new Set(payload.folders);
    for (const item of imported) {
      if (item.folder) folderSet.add(item.folder);
    }
    await persistVaultChange({
      ...payload,
      folders: Array.from(folderSet),
      entries: [...imported, ...payload.entries],
      changesSinceBackup: (payload.changesSinceBackup ?? 0) + imported.length,
    });
    if (imported[0]) {
      setSelectedEntryId(imported[0].id);
    }
  };

  if (booting) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50 text-slate-500 dark:bg-[#0b0e14] dark:text-slate-400">
        Loading local encrypted vault...
      </div>
    );
  }

  if (!payload || !vaultKey || !envelope) {
    return (
      <>
        <VaultLockScreen
          existingEnvelope={envelope}
          onUnlocked={(env, unlockedPayload, key, recovery) => {
            setEnvelope(env);
            setPayload(unlockedPayload);
            setVaultKey(key);
            setFreshRecoveryKey(recovery);
            void requestPersistentStorage();
          }}
          onRestoreEnvelope={(restoredEnv) => {
            setEnvelope(restoredEnv);
          }}
          isDark={isDark}
          onToggleTheme={() => setIsDark((v) => !v)}
        />
        {!isOnline && (
          <div className="fixed bottom-4 left-4 z-50 flex items-center gap-2 rounded-xl border border-amber-500/30 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-800 backdrop-blur-md dark:text-amber-200">
            <WifiOff className="h-3.5 w-3.5" />
            <span>Offline Mode — Local vault ready</span>
          </div>
        )}
      </>
    );
  }

  const nativeDesktop = location.origin === "https://vault.subvault-dev.invalid";
  const allFolders = Array.from(
    new Set([
      ...payload.folders,
      ...activeEntries.map((e) => e.folder || 'Personal'),
    ])
  );

  return (
    <div className={`vault-app ${nativeDesktop ? "vault-app--native" : ""} min-h-screen bg-slate-50 text-slate-900 dark:bg-[#0b0e14] dark:text-slate-100 flex flex-col`}>
      {/* Desktop Top Bar Contract: 3 clean zones separated by gap-8 */}
      <header className="hidden lg:flex items-center justify-between gap-8 border-b border-slate-200 bg-white/80 px-6 py-3.5 backdrop-blur-md dark:border-slate-800 dark:bg-[#0b0e14]/90 sticky top-0 z-30">
        {/* Zone 1: Single-element Brand Wordmark */}
        <button
          type="button"
          onClick={() => setActiveTab('vault')}
          className="flex items-center gap-2.5 text-lg font-semibold tracking-tight text-slate-900 dark:text-white whitespace-nowrap shrink-0"
        >
          <img src="./subvault-brand.png" alt="" data-subvault-brand className="h-7 w-7 rounded-md object-contain" />
          <span>Sub Vault</span>
        </button>

        {/* Zone 2: Clean single-line text nav links */}
        <nav className="flex items-center gap-7 text-sm font-medium">
          <button
            type="button"
            onClick={() => setActiveTab('vault')}
            className={`whitespace-nowrap shrink-0 transition-colors ${
              activeTab === 'vault'
                ? 'text-teal-600 dark:text-teal-400'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
            }`}
          >
            Vault
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('2fa')} aria-current={activeTab === '2fa' ? 'page' : undefined}
            className={`whitespace-nowrap shrink-0 transition-colors ${
              activeTab === '2fa'
                ? 'text-teal-600 dark:text-teal-400'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
            }`}
          >
            2FA Codes
          </button>
          <button
            type="button"
            onClick={() => setImportModalTab('passwords')}
            className="whitespace-nowrap shrink-0 text-slate-600 transition-colors hover:text-slate-900 dark:text-slate-400 dark:hover:text-white"
          >
            Import
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('sync')} aria-current={activeTab === 'sync' ? 'page' : undefined}
            className={`whitespace-nowrap shrink-0 transition-colors ${
              activeTab === 'sync'
                ? 'text-teal-600 dark:text-teal-400'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
            }`}
          >
            Backups &amp; settings
          </button>
        </nav>

        {/* Zone 3: Single Primary Action */}
        <div className="shrink-0">
          <button
            type="button"
            onClick={() => setEditorEntry('new')}
            className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-teal-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-teal-500 whitespace-nowrap shrink-0"
          >
            <Plus className="h-4 w-4" />
            <span>New Connection</span>
          </button>
        </div>
      </header>

      {/* Mobile Compact Top Header (<= 56px) */}
      <header className="vault-compact-header sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-slate-200 bg-white/90 px-4 pt-safe backdrop-blur-md dark:border-slate-800 dark:bg-[#0b0e14]/90 lg:hidden">
        {activeTab === 'vault' && mobileShowDetail && selectedEntry ? (
          <button
            type="button"
            onClick={() => setMobileShowDetail(false)}
            className="inline-flex min-h-[44px] items-center gap-1.5 text-sm font-semibold text-teal-600 dark:text-teal-400"
          >
            <ArrowLeft className="h-4 w-4" />
            <span>All</span>
          </button>
        ) : (
          <div className="flex items-center gap-2 text-base font-semibold text-slate-900 dark:text-white">
            <img src="./subvault-brand.png" alt="" data-subvault-brand className="h-7 w-7 rounded-md object-contain" />
            <span>Sub Vault</span>
          </div>
        )}

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setIsDark((v) => !v)}
            className="flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
            aria-label="Toggle color theme"
          >
            {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
          <button
            type="button"
            onClick={handleLockVault}
            className="flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
            aria-label="Lock vault"
          >
            <Lock className="h-4 w-4" />
          </button>
          <button
            type="button"
            onClick={() => setEditorEntry('new')}
            className="inline-flex min-h-[40px] items-center gap-1 rounded-xl bg-teal-600 px-3 text-xs font-semibold text-white hover:bg-teal-500"
          >
            <Plus className="h-4 w-4" />
            <span>Add</span>
          </button>
        </div>
      </header>

      {/* Main Content Workspace */}
      <div className="vault-app-content flex flex-1 pb-20 lg:pb-0">
        {/* Desktop Sidebar */}
        <aside className="hidden w-[260px] shrink-0 flex-col justify-between border-r border-slate-200 bg-white/60 p-4 dark:border-slate-800 dark:bg-slate-900/40 lg:flex">
          <div className="space-y-6">
            <div className="space-y-1">
              <div className="px-3 pb-1 text-xs font-semibold text-slate-500 dark:text-slate-400">
                Views
              </div>
              <button
                type="button"
                onClick={() => {
                  setActiveTab('vault');
                  setFilter({ kind: 'all' });
                }}
                className={`flex min-h-[40px] w-full items-center justify-between rounded-xl px-3 text-sm font-medium transition-colors ${
                  activeTab === 'vault' && filter.kind === 'all'
                    ? 'bg-teal-500/15 text-teal-700 dark:text-teal-300'
                    : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <KeyRound className="h-4 w-4" />
                  <span>All Connections</span>
                </span>
                <span className="font-mono text-xs tabular-nums text-slate-500">
                  {activeEntries.length}
                </span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setActiveTab('vault');
                  setFilter({ kind: 'favorites' });
                }}
                className={`flex min-h-[40px] w-full items-center justify-between rounded-xl px-3 text-sm font-medium transition-colors ${
                  activeTab === 'vault' && filter.kind === 'favorites'
                    ? 'bg-teal-500/15 text-teal-700 dark:text-teal-300'
                    : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Star className="h-4 w-4" />
                  <span>Favorites</span>
                </span>
                <span className="font-mono text-xs tabular-nums text-slate-500">
                  {activeEntries.filter((e) => e.favorite).length}
                </span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setActiveTab('vault');
                  setFilter({ kind: 'has2fa' });
                }}
                className={`flex min-h-[40px] w-full items-center justify-between rounded-xl px-3 text-sm font-medium transition-colors ${
                  activeTab === 'vault' && filter.kind === 'has2fa'
                    ? 'bg-teal-500/15 text-teal-700 dark:text-teal-300'
                    : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <ShieldCheck className="h-4 w-4" />
                  <span>Has 2FA</span>
                </span>
                <span className="font-mono text-xs tabular-nums text-slate-500">
                  {activeEntries.filter((e) => Boolean(e.totp)).length}
                </span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setActiveTab('vault');
                  setFilter({ kind: 'needsBackupCodes' });
                }}
                className={`flex min-h-[40px] w-full items-center justify-between rounded-xl px-3 text-sm font-medium transition-colors ${
                  activeTab === 'vault' && filter.kind === 'needsBackupCodes'
                    ? 'bg-teal-500/15 text-teal-700 dark:text-teal-300'
                    : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <ShieldAlert className="h-4 w-4" />
                  <span>Needs Backup Codes</span>
                </span>
                <span className="font-mono text-xs tabular-nums text-amber-600 dark:text-amber-400">
                  {needsBackupCodesCount}
                </span>
              </button>
            </div>

            <div className="space-y-1">
              <div className="px-3 pb-1 text-xs font-semibold text-slate-500 dark:text-slate-400">
                Folders
              </div>
              {allFolders.map((folderName) => {
                const count = activeEntries.filter(
                  (e) => (e.folder || 'Personal') === folderName
                ).length;
                const isActive =
                  activeTab === 'vault' &&
                  filter.kind === 'folder' &&
                  filter.name === folderName;
                return (
                  <button
                    key={folderName}
                    type="button"
                    onClick={() => {
                      setActiveTab('vault');
                      setFilter({ kind: 'folder', name: folderName });
                    }}
                    className={`flex min-h-[38px] w-full items-center justify-between rounded-xl px-3 text-sm transition-colors ${
                      isActive
                        ? 'bg-teal-500/15 font-medium text-teal-700 dark:text-teal-300'
                        : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 truncate">
                      <Folder className="h-4 w-4 shrink-0 text-slate-400" />
                      <span className="truncate">{folderName}</span>
                    </span>
                    <span className="font-mono text-xs tabular-nums text-slate-500">{count}</span>
                  </button>
                );
              })}

              {trashedEntries.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setActiveTab('vault');
                    setFilter({ kind: 'trash' });
                  }}
                  className={`flex min-h-[38px] w-full items-center justify-between rounded-xl px-3 text-sm transition-colors ${
                    activeTab === 'vault' && filter.kind === 'trash'
                      ? 'bg-rose-500/15 font-medium text-rose-600 dark:text-rose-400'
                      : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800/70'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Trash2 className="h-4 w-4" />
                    <span>Trash</span>
                  </span>
                  <span className="font-mono text-xs tabular-nums">{trashedEntries.length}</span>
                </button>
              )}
            </div>
          </div>

          <div className="space-y-2 border-t border-slate-200 pt-4 dark:border-slate-800">
            <PWAInstallButton compact />
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={cycleGlassTint}
                title="Cycle frosted glass tint"
                className="flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-none border border-slate-200 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                {isDark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
                <span>{TINT_OPTIONS.find((t) => t.id === glassTint)?.label ?? 'Tint'}</span>
              </button>
              <button
                type="button"
                onClick={handleLockVault}
                className="flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-none border border-slate-200 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <Lock className="h-3.5 w-3.5" />
                <span>Lock</span>
              </button>
            </div>
          </div>
        </aside>

        {/* Active View Area */}
        <main className="vault-workspace flex-1 min-w-0 p-4 sm:p-6" data-vault-view={activeTab}>
          {activeTab === '2fa' ? (
            <AuthenticatorView
              entries={payload.entries}
              onOpenImport2FA={() => setImportModalTab('2fa')}
              onSelectEntry={(entry) => {
                setSelectedEntryId(entry.id);
                setActiveTab('vault');
                setMobileShowDetail(true);
              }}
            />
          ) : activeTab === 'sync' ? (
            <SyncAndBackupView
              envelope={envelope}
              payload={payload}
              vaultKey={vaultKey}
              onUpdateVault={persistVaultChange}
              onReplaceEnvelope={(newEnv) => {
                setEnvelope(newEnv);
                handleLockVault();
              }}
              initialRecoveryKey={freshRecoveryKey}
            />
          ) : (
            /* Vault Browser: Responsive List + Detail Inspector */
            <div className="vault-browser mx-auto grid h-full max-w-6xl gap-6 lg:grid-cols-[350px_1fr]">
              {/* Left List Column */}
              <div
                className={`vault-list-column flex flex-col gap-3 ${
                  mobileShowDetail && selectedEntry ? 'hidden lg:flex' : 'flex'
                }`}
              >
                <div className="relative">
                  <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                  <input
                    type="search"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search connections, emails, folders..."
                    className="min-h-[44px] w-full rounded-xl border border-slate-200 bg-white pl-10 pr-4 text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-500 focus:outline-none dark:border-slate-800 dark:bg-[#111923] dark:text-white"
                  />
                </div>

                {/* Mobile Folder Quick Strip */}
                                <label className="vault-native-filter hidden items-center gap-2 text-xs">
                  <span className="font-medium">Folder</span>
                  <select
                    aria-label="Filter connections"
                    className="min-w-0 rounded-lg border border-slate-200 bg-white px-2 dark:border-slate-800 dark:bg-[#111923]"
                    value={filter.kind === 'folder' ? 'folder:' + filter.name : filter.kind}
                    onChange={(e) => {
                      const value = e.target.value;
                      if (value.startsWith('folder:')) setFilter({kind:'folder',name:value.slice(7)});
                      else if (value === 'needsBackupCodes') setFilter({kind:'needsBackupCodes'});
                      else setFilter({kind:'all'});
                    }}
                  >
                    <option value="all">All ({activeEntries.length})</option>
                    <option value="needsBackupCodes">Needs backup ({needsBackupCodesCount})</option>
                    {allFolders.map((name) => <option key={name} value={'folder:' + name}>{name}</option>)}
                  </select>
                </label>
                <div className="vault-folder-strip flex items-center gap-1.5 overflow-x-auto pb-1 lg:hidden">
                  <button
                    type="button"
                    onClick={() => setFilter({ kind: 'all' })}
                    className={`min-h-[38px] rounded-xl px-3 text-xs font-medium whitespace-nowrap shrink-0 ${
                      filter.kind === 'all'
                        ? 'bg-teal-600 text-white'
                        : 'border border-slate-200 bg-white text-slate-700 dark:border-slate-800 dark:bg-[#111923] dark:text-slate-300'
                    }`}
                  >
                    All ({activeEntries.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilter({ kind: 'needsBackupCodes' })}
                    className={`min-h-[38px] rounded-xl px-3 text-xs font-medium whitespace-nowrap shrink-0 ${
                      filter.kind === 'needsBackupCodes'
                        ? 'bg-teal-600 text-white'
                        : 'border border-slate-200 bg-white text-slate-700 dark:border-slate-800 dark:bg-[#111923] dark:text-slate-300'
                    }`}
                  >
                    Needs Backup ({needsBackupCodesCount})
                  </button>
                  {allFolders.map((fname) => (
                    <button
                      key={fname}
                      type="button"
                      onClick={() => setFilter({ kind: 'folder', name: fname })}
                      className={`min-h-[38px] rounded-xl px-3 text-xs font-medium whitespace-nowrap shrink-0 ${
                        filter.kind === 'folder' && filter.name === fname
                          ? 'bg-teal-600 text-white'
                          : 'border border-slate-200 bg-white text-slate-700 dark:border-slate-800 dark:bg-[#111923] dark:text-slate-300'
                      }`}
                    >
                      {fname}
                    </button>
                  ))}
                </div>

                {filteredEntries.length === 0 ? (
                  <div className="vault-empty rounded-2xl border border-slate-200 bg-white p-6 text-center dark:border-slate-800 dark:bg-[#111923]">
                    <KeyRound className="mx-auto h-9 w-9 text-teal-500" />
                    <h2 className="mt-3 text-base font-semibold text-slate-900 dark:text-white">
                      {activeEntries.length === 0
                        ? 'Your Local Vault is Ready'
                        : 'No matching connections'}
                    </h2>
                    <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                      {activeEntries.length === 0
                        ? 'Add a login or import saved passwords. They stay on this PC.'
                        : 'Try another search term or switch folder filters.'}
                    </p>
                    {activeEntries.length === 0 && (
                      <div className="vault-empty-actions mt-4 flex flex-col gap-2">
                        <button
                          type="button"
                          onClick={() => setEditorEntry('new')}
                          className="min-h-[44px] w-full rounded-xl bg-teal-600 px-4 text-sm font-semibold text-white hover:bg-teal-500"
                        >
                          Add First Connection
                        </button>
                        <button
                          type="button"
                          onClick={() => setImportModalTab('passwords')}
                          className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-xl border border-slate-300 px-4 text-sm font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                        >
                          <Upload className="h-4 w-4 text-teal-500" />
                          <span>Import passwords</span>
                        </button>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="vault-entry-list divide-y divide-slate-200 overflow-hidden rounded-2xl border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-[#111923]">
                    {filteredEntries.map((entry) => {
                      const isSelected = selectedEntry?.id === entry.id;
                      const unusedCodes = entry.backupCodes.filter((b) => !b.used).length;
                      return (
                        <button
                          key={entry.id}
                          type="button"
                          onClick={() => {
                            setSelectedEntryId(entry.id);
                            setMobileShowDetail(true);
                          }}
                          className={`flex min-h-[64px] w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors ${
                            isSelected
                              ? 'bg-teal-500/10 dark:bg-teal-500/15'
                              : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                          }`}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5">
                              <span className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                                {entry.title}
                              </span>
                              {entry.favorite && (
                                <Star className="h-3.5 w-3.5 shrink-0 fill-amber-400 text-amber-400" />
                              )}
                            </div>
                            <div className="mt-0.5 truncate text-xs text-slate-500 dark:text-slate-400">
                              {entry.username || 'No username'} · {entry.folder || 'Personal'}
                              {entry.totp ? ' · 2FA' : ''}
                              {entry.backupCodes.length > 0
                                ? ` · ${unusedCodes}/${entry.backupCodes.length} codes`
                                : ''}
                            </div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Right Detail Pane */}
              <div
                className={`${
                  mobileShowDetail && selectedEntry ? 'block' : 'hidden lg:block'
                }`}
              >
                {selectedEntry ? (
                  <EntryDetailPanel
                    entry={selectedEntry}
                    onEdit={(e) => setEditorEntry(e)}
                    onDelete={handleDeleteEntry}
                    onRestore={handleRestoreEntry}
                    onToggleFavorite={handleToggleFavorite}
                    onUpdateBackupCodes={handleUpdateBackupCodes}
                  />
                ) : (
                  <div className="flex h-full min-h-[320px] flex-col items-center justify-center rounded-2xl border border-dashed border-slate-300 p-8 text-center dark:border-slate-800">
                    <ShieldCheck className="h-10 w-10 text-teal-500/70" />
                    <h3 className="mt-3 text-base font-semibold text-slate-900 dark:text-white">
                      Select a Connection
                    </h3>
                    <p className="mt-1 max-w-sm text-xs text-slate-500 dark:text-slate-400">
                      Pick any saved login on the left to view its password, live 2FA code, and single-use backup codes.
                    </p>
                  </div>
                )}
              </div>
            </div>
          )}
        </main>
      </div>

      {/* Mobile Thumb-Zone Bottom Tab Bar (<= 15% height) */}
      <nav
        className="vault-compact-nav fixed bottom-0 left-0 right-0 z-40 grid h-16 grid-cols-4 border-t border-slate-200 bg-white/95 pb-safe backdrop-blur-md dark:border-slate-800 dark:bg-[#0b0e14]/95 lg:hidden"
        aria-label="Primary navigation"
      >
        <button
          type="button"
          onClick={() => {
            setActiveTab('vault');
            setMobileShowDetail(false);
          }}
          className={`flex min-h-[44px] flex-col items-center justify-center gap-0.5 text-[11px] font-medium ${
            activeTab === 'vault'
              ? 'text-teal-600 dark:text-teal-400'
              : 'text-slate-500 dark:text-slate-400'
          }`}
        >
          <KeyRound className="h-5 w-5" />
          <span>Vault</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('2fa')} aria-current={activeTab === '2fa' ? 'page' : undefined}
          className={`flex min-h-[44px] flex-col items-center justify-center gap-0.5 text-[11px] font-medium ${
            activeTab === '2fa'
              ? 'text-teal-600 dark:text-teal-400'
              : 'text-slate-500 dark:text-slate-400'
          }`}
        >
          <ShieldCheck className="h-5 w-5" />
          <span>2FA</span>
        </button>

        <button
          type="button"
          onClick={() => setImportModalTab('passwords')}
          className="flex min-h-[44px] flex-col items-center justify-center gap-0.5 text-[11px] font-medium text-slate-500 dark:text-slate-400"
        >
          <Upload className="h-5 w-5" />
          <span>Import</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('sync')} aria-current={activeTab === 'sync' ? 'page' : undefined}
          className={`flex min-h-[44px] flex-col items-center justify-center gap-0.5 text-[11px] font-medium ${
            activeTab === 'sync'
              ? 'text-teal-600 dark:text-teal-400'
              : 'text-slate-500 dark:text-slate-400'
          }`}
        >
          <ArrowLeftRight className="h-5 w-5" />
          <span>Backups</span>
        </button>
      </nav>

      {/* Modals */}
      {editorEntry !== null && (
        <EntryEditorModal
          initialEntry={editorEntry === 'new' ? null : editorEntry}
          folders={allFolders}
          onSave={handleSaveEntry}
          onClose={() => setEditorEntry(null)}
        />
      )}

      {importModalTab !== null && (
        <ImportModal
          existingEntries={payload.entries}
          initialTab={importModalTab}
          onImportEntries={handleImportEntries}
          onClose={() => setImportModalTab(null)}
        />
      )}

      {!isOnline && (
        <div className="fixed bottom-20 left-4 z-40 flex items-center gap-2 rounded-xl border border-amber-500/30 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-800 backdrop-blur-md dark:text-amber-200 lg:bottom-4">
          <WifiOff className="h-3.5 w-3.5" />
          <span>Offline Mode — Local vault active</span>
        </div>
      )}
    </div>
  );
}
