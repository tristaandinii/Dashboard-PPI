import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type {
  AppSettings,
  AuditRecord,
  FullAppState,
  NavFilterPreset,
  NavPage,
  PeriodFilterMode,
  UserAccount,
} from '../types/ppi';
import { signInWithGooglePopup, signOutGoogleAuth } from '../services/googleAuth';

export const ACTIVE_GAS_URL_STORAGE_KEY = 'mhk_ppi_active_gas_url';

export function isValidGasExecUrl(url: string): boolean {
  const trimmed = (url || '').trim();
  return trimmed.startsWith('https://script.google.com/macros/s/') && trimmed.endsWith('/exec');
}

function readStoredActiveGasUrl(): string {
  if (typeof window === 'undefined') return '';
  try {
    return (window.localStorage.getItem(ACTIVE_GAS_URL_STORAGE_KEY) || '').trim();
  } catch {
    return '';
  }
}

function writeStoredActiveGasUrl(url: string): void {
  if (typeof window === 'undefined') return;
  try {
    const cleaned = url.trim();
    if (cleaned) {
      window.localStorage.setItem(ACTIVE_GAS_URL_STORAGE_KEY, cleaned);
    } else {
      window.localStorage.removeItem(ACTIVE_GAS_URL_STORAGE_KEY);
    }
  } catch {
    // ignore storage quota / privacy mode errors
  }
}

export interface ToastNotice {
  id: string;
  type: 'success' | 'error' | 'info';
  message: string;
}

interface AuthStatusInfo {
  loading: boolean;
  needsInitialSetup: boolean;
  googleAuthEnabled: boolean;
  pinAuthEnabled: boolean;
  hasStaffAccounts: boolean;
  hospitalName: string;
  appName: string;
  logoDataUrl: string;
}

export interface PinLoginResult {
  ok: boolean;
  error?: string;
  code?: string;
  retryAfterSeconds?: number;
  lockedUntil?: number;
  remainingAttempts?: number;
}

interface PpiContextValue {
  authStatus: AuthStatusInfo;
  currentUser: UserAccount | null;
  state: FullAppState | null;
  filteredAudits: AuditRecord[];
  availableYears: string[];
  selectedYear: string;
  periodFilter: PeriodFilterMode;
  nextAuditNumber: string;
  loadingState: boolean;
  syncingGas: boolean;
  activeGasUrl: string;
  activePage: NavPage;
  editingAudit: AuditRecord | null;
  navFilterPreset: NavFilterPreset | null;
  smartSearchOpen: boolean;
  toasts: ToastNotice[];
  setSelectedYear: (year: string) => void;
  setPeriodFilter: (mode: PeriodFilterMode) => void;
  setActivePage: (page: NavPage) => void;
  navigateWithFilter: (page: NavPage, preset?: NavFilterPreset | null) => void;
  clearNavFilterPreset: () => void;
  setEditingAudit: (audit: AuditRecord | null) => void;
  setSmartSearchOpen: (open: boolean) => void;
  setActiveGasUrl: (url: string) => void;
  updateCurrentUser: (user: UserAccount) => void;
  updateSettingsLocal: (settings: AppSettings) => void;
  replaceStateLocal: (nextState: FullAppState) => void;
  notify: (type: ToastNotice['type'], message: string) => void;
  dismissToast: (id: string) => void;
  refreshState: () => Promise<void>;
  triggerQuickSync: () => Promise<void>;
  bootstrapAdmin: (payload: {
    username: string;
    fullName: string;
    email: string;
    password: string;
  }) => Promise<{ ok: boolean; error?: string }>;
  loginWithGoogle: () => Promise<{ ok: boolean; error?: string }>;
  loginWithPin: (pin: string) => Promise<PinLoginResult>;
  login: (username: string, password: string, rememberMe?: boolean) => Promise<{ ok: boolean; error?: string }>;
  logout: () => Promise<void>;
  apiFetch: <T = Record<string, unknown>>(
    path: string,
    options?: RequestInit
  ) => Promise<{ ok: boolean; data?: T; error?: string }>;
  getNextAuditNumberForDate: (dateStr: string) => Promise<string>;
}

const PpiContext = createContext<PpiContextValue | null>(null);

export const PpiProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const tokenRef = useRef<string | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatusInfo>({
    loading: true,
    needsInitialSetup: false,
    googleAuthEnabled: true,
    pinAuthEnabled: true,
    hasStaffAccounts: false,
    hospitalName: 'Mayapada Hospital Kuningan',
    appName: 'Dashboard Audit Supervisi PPI',
    logoDataUrl: '',
  });
  const [currentUser, setCurrentUser] = useState<UserAccount | null>(null);
  const currentUserRef = useRef<UserAccount | null>(null);
  useEffect(() => {
    currentUserRef.current = currentUser;
  }, [currentUser]);
  const [state, setState] = useState<FullAppState | null>(null);
  const [nextAuditNumber, setNextAuditNumber] = useState<string>('');
  const [loadingState, setLoadingState] = useState(false);
  const [syncingGas, setSyncingGas] = useState(false);
  const [activeGasUrl, setActiveGasUrlState] = useState<string>(() => readStoredActiveGasUrl());
  const activeGasUrlRef = useRef<string>(activeGasUrl);
  const [activePage, setActivePageState] = useState<NavPage>('dashboard');

  const setActiveGasUrl = useCallback((url: string) => {
    const cleaned = url.trim();
    activeGasUrlRef.current = cleaned;
    setActiveGasUrlState(cleaned);
    writeStoredActiveGasUrl(cleaned);
  }, []);
  const [editingAudit, setEditingAudit] = useState<AuditRecord | null>(null);
  const [navFilterPreset, setNavFilterPreset] = useState<NavFilterPreset | null>(null);
  const [smartSearchOpen, setSmartSearchOpen] = useState(false);
  const [selectedYear, setSelectedYear] = useState<string>('ALL');
  const [periodFilter, setPeriodFilter] = useState<PeriodFilterMode>('all');
  const [toasts, setToasts] = useState<ToastNotice[]>([]);

  const setActivePage = useCallback((page: NavPage) => {
    setActivePageState(page);
  }, []);

  const navigateWithFilter = useCallback((page: NavPage, preset: NavFilterPreset | null = null) => {
    setNavFilterPreset(preset);
    setActivePageState(page);
  }, []);

  const clearNavFilterPreset = useCallback(() => {
    setNavFilterPreset(null);
  }, []);

  const notify = useCallback((type: ToastNotice['type'], message: string) => {
    const id = `t-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [...prev.slice(-3), { id, type, message }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4200);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const apiFetch = useCallback(
    async <T = Record<string, unknown>>(
      path: string,
      options: RequestInit = {}
    ): Promise<{ ok: boolean; data?: T; error?: string }> => {
      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
          ...(options.headers as Record<string, string> | undefined),
        };
        if (tokenRef.current) {
          headers.Authorization = `Bearer ${tokenRef.current}`;
        }
        const res = await fetch(path, {
          ...options,
          credentials: 'include',
          headers,
        });
        const json = await res.json().catch(() => ({}));
        const isAuthEndpoint = path.startsWith('/api/auth/');
        if (res.status === 401 && !isAuthEndpoint && (tokenRef.current || currentUserRef.current)) {
          tokenRef.current = null;
          setCurrentUser(null);
          setState(null);
          notify('error', json.error || 'Sesi berakhir. Silakan login kembali.');
          return { ok: false, error: json.error || 'Unauthorized' };
        }
        if (!res.ok || json.ok === false) {
          return { ok: false, data: json as T, error: json.error || `Permintaan gagal (${res.status}).` };
        }
        return { ok: true, data: json as T };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : 'Gagal terhubung ke server.',
        };
      }
    },
    [notify]
  );

  const mergeIncomingState = useCallback((incoming: FullAppState) => {
    const storedUrl = activeGasUrlRef.current;
    const serverUrl = (incoming.settings?.gasWebAppUrl || '').trim();
    // Hydrate localStorage activeGasUrl once if empty and server already has a saved URL
    if (!storedUrl && serverUrl) {
      activeGasUrlRef.current = serverUrl;
      setActiveGasUrlState(serverUrl);
      writeStoredActiveGasUrl(serverUrl);
    }

    let effectiveSettings: AppSettings = incoming.settings;
    setState((prev) => {
      const prevTs = prev?.settings?.updatedAt ?? 0;
      const nextTs = incoming.settings?.updatedAt ?? 0;
      const baseSettings = prev && prevTs > nextTs ? prev.settings : incoming.settings;
      const resolvedGasUrl = activeGasUrlRef.current || (baseSettings?.gasWebAppUrl || '').trim();
      effectiveSettings = {
        ...baseSettings,
        gasWebAppUrl: resolvedGasUrl,
      };
      return { ...incoming, settings: effectiveSettings };
    });
    if (effectiveSettings) {
      setAuthStatus((prev) => ({
        ...prev,
        hospitalName: effectiveSettings.hospitalName,
        appName: effectiveSettings.appName,
        logoDataUrl: effectiveSettings.logoDataUrl,
      }));
    }
  }, []);

  const refreshState = useCallback(async () => {
    setLoadingState(true);
    const res = await apiFetch<{ ok: true; data: FullAppState; nextAuditNumber: string }>('/api/state');
    setLoadingState(false);
    if (res.ok && res.data) {
      mergeIncomingState(res.data.data);
      setNextAuditNumber(res.data.nextAuditNumber || '');
    } else if (res.error) {
      notify('error', res.error);
    }
  }, [apiFetch, mergeIncomingState, notify]);

  const updateSettingsLocal = useCallback((settings: AppSettings) => {
    setState((prev) => (prev ? { ...prev, settings } : prev));
    setAuthStatus((prev) => ({
      ...prev,
      hospitalName: settings.hospitalName,
      appName: settings.appName,
      logoDataUrl: settings.logoDataUrl,
    }));
  }, []);

  const replaceStateLocal = useCallback(
    (nextState: FullAppState) => {
      mergeIncomingState(nextState);
    },
    [mergeIncomingState]
  );

  const loadAuthStatusAndRestoreSession = useCallback(async () => {
    try {
      const [statusRes, meRes] = await Promise.all([
        fetch('/api/auth/status', { credentials: 'include' }),
        fetch('/api/auth/me', {
          credentials: 'include',
          headers: { 'X-Requested-With': 'XMLHttpRequest' },
        }),
      ]);

      const statusJson = await statusRes.json().catch(() => ({}));
      let restoredUser: UserAccount | null = null;

      if (meRes.ok) {
        const meJson = await meRes.json().catch(() => ({}));
        if (meJson.ok && meJson.user) {
          if (typeof meJson.token === 'string' && meJson.token) {
            tokenRef.current = meJson.token;
          }
          restoredUser = meJson.user as UserAccount;
          setCurrentUser(restoredUser);
        }
      }

      setAuthStatus({
        loading: false,
        needsInitialSetup: Boolean(statusJson.needsInitialSetup),
        googleAuthEnabled: statusJson.googleAuthEnabled !== false,
        pinAuthEnabled: statusJson.pinAuthEnabled !== false,
        hasStaffAccounts: Boolean(statusJson.hasStaffAccounts),
        hospitalName: statusJson.hospitalName || 'Mayapada Hospital Kuningan',
        appName: statusJson.appName || 'Dashboard Audit Supervisi PPI',
        logoDataUrl: statusJson.logoDataUrl || '',
      });

      if (restoredUser) {
        await refreshState();
      }
    } catch {
      setAuthStatus((prev) => ({ ...prev, loading: false }));
    }
  }, [refreshState]);

  useEffect(() => {
    void loadAuthStatusAndRestoreSession();
  }, [loadAuthStatusAndRestoreSession]);

  const triggerQuickSync = useCallback(async () => {
    const targetUrl = activeGasUrlRef.current.trim();
    if (!targetUrl || !isValidGasExecUrl(targetUrl)) {
      notify(
        'info',
        'Simpan URL Web App Google Apps Script yang valid (https://script.google.com/macros/s/.../exec) di menu Admin & Pengaturan terlebih dahulu.'
      );
      return;
    }
    setSyncingGas(true);
    const res = await apiFetch<{ ok: true; message: string; state?: FullAppState }>('/api/gas/sync', {
      method: 'POST',
      body: JSON.stringify({ action: 'push', webAppUrl: targetUrl }),
    });
    setSyncingGas(false);
    if (res.ok && res.data) {
      if (res.data.state) mergeIncomingState(res.data.state);
      else await refreshState();
      notify('success', res.data.message || 'Sinkronisasi Google Sheets berhasil.');
    } else {
      setState((prev) =>
        prev
          ? {
              ...prev,
              settings: {
                ...prev.settings,
                lastGasSyncStatus: 'error',
                lastGasSyncMessage: res.error || 'Sinkronisasi Google Sheets gagal.',
                updatedAt: Date.now(),
              },
            }
          : prev
      );
      notify('error', res.error || 'Sinkronisasi Google Sheets gagal.');
    }
  }, [apiFetch, mergeIncomingState, notify, refreshState]);

  const bootstrapAdmin = useCallback(
    async (payload: { username: string; fullName: string; email: string; password: string }) => {
      const res = await apiFetch<{ ok: true; token: string; user: UserAccount }>(
        '/api/auth/bootstrap-admin',
        { method: 'POST', body: JSON.stringify(payload) }
      );
      if (res.ok && res.data) {
        tokenRef.current = res.data.token;
        setCurrentUser(res.data.user);
        setAuthStatus((prev) => ({ ...prev, needsInitialSetup: false }));
        setActivePageState('dashboard');
        notify('success', `Akun Super Admin "${res.data.user.username}" berhasil diaktifkan.`);
        await refreshState();
        return { ok: true };
      }
      return { ok: false, error: res.error };
    },
    [apiFetch, notify, refreshState]
  );

  const loginWithGoogle = useCallback(async (): Promise<{ ok: boolean; error?: string }> => {
    try {
      const popupResult = await signInWithGooglePopup();
      const res = await apiFetch<{ ok: true; token: string; user: UserAccount }>('/api/auth/google', {
        method: 'POST',
        body: JSON.stringify({
          accessToken: popupResult.accessToken,
          idToken: popupResult.idToken,
        }),
      });

      if (res.ok && res.data?.user) {
        tokenRef.current = res.data.token;
        setCurrentUser(res.data.user);
        setActivePageState('dashboard');
        notify('success', `Selamat datang, ${res.data.user.fullName}.`);
        await refreshState();
        return { ok: true };
      }

      // Immediately terminate Google session on client if server denied access
      await signOutGoogleAuth();
      return {
        ok: false,
        error: res.error || 'Akses ditolak. Akun Google Anda belum terdaftar.',
      };
    } catch (err: unknown) {
      await signOutGoogleAuth();
      const code = typeof err === 'object' && err !== null && 'code' in err ? String((err as { code?: string }).code) : '';
      if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
        return { ok: false, error: 'Proses masuk dengan Google dibatalkan. Silakan coba lagi.' };
      }
      if (code === 'auth/popup-blocked') {
        return {
          ok: false,
          error: 'Popup login Google diblokir oleh browser. Izinkan popup untuk situs ini lalu coba kembali.',
        };
      }
      if (code === 'auth/unauthorized-domain') {
        const host = typeof window !== 'undefined' ? window.location.hostname : 'domain ini';
        return {
          ok: false,
          error: `Domain "${host}" belum didaftarkan pada Firebase Authentication (Authorized Domains). Tambahkan domain tersebut di Firebase Console, atau masuk menggunakan PIN 6 digit.`,
        };
      }
      return {
        ok: false,
        error: err instanceof Error ? err.message : 'Gagal melakukan autentikasi Google.',
      };
    }
  }, [apiFetch, notify, refreshState]);

  const loginWithPin = useCallback(
    async (pin: string): Promise<PinLoginResult> => {
      const res = await apiFetch<{
        ok?: boolean;
        token?: string;
        user?: UserAccount;
        error?: string;
        code?: string;
        retryAfterSeconds?: number;
        lockedUntil?: number;
        remainingAttempts?: number;
      }>('/api/auth/pin', {
        method: 'POST',
        body: JSON.stringify({ pin }),
      });

      if (res.ok && res.data?.user && res.data?.token) {
        tokenRef.current = res.data.token;
        setCurrentUser(res.data.user);
        setActivePageState('dashboard');
        notify('success', `Selamat datang, ${res.data.user.fullName}.`);
        await refreshState();
        return { ok: true };
      }

      return {
        ok: false,
        error: res.error || 'PIN yang Anda masukkan salah.',
        code: res.data?.code,
        retryAfterSeconds: res.data?.retryAfterSeconds,
        lockedUntil: res.data?.lockedUntil,
        remainingAttempts: res.data?.remainingAttempts,
      };
    },
    [apiFetch, notify, refreshState]
  );

  const login = useCallback(
    async (username: string, password: string, rememberMe = false) => {
      const res = await apiFetch<{ ok: true; token: string; user: UserAccount }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password, rememberMe }),
      });
      if (res.ok && res.data) {
        tokenRef.current = res.data.token;
        setCurrentUser(res.data.user);
        setActivePageState('dashboard');
        notify('success', `Selamat datang, ${res.data.user.fullName}.`);
        await refreshState();
        return { ok: true };
      }
      return { ok: false, error: res.error || 'Username atau password salah.' };
    },
    [apiFetch, notify, refreshState]
  );

  const logout = useCallback(async () => {
    await apiFetch('/api/auth/logout', { method: 'POST' });
    await signOutGoogleAuth();
    tokenRef.current = null;
    setCurrentUser(null);
    setState(null);
    setEditingAudit(null);
    setNavFilterPreset(null);
    setActivePageState('dashboard');
    notify('info', 'Anda telah keluar dari sistem.');
  }, [apiFetch, notify]);

  const getNextAuditNumberForDate = useCallback(
    async (dateStr: string) => {
      const res = await apiFetch<{ ok: true; auditNumber: string }>(
        `/api/audits/next-number?date=${encodeURIComponent(dateStr)}`
      );
      if (res.ok && res.data?.auditNumber) {
        setNextAuditNumber(res.data.auditNumber);
        return res.data.auditNumber;
      }
      return nextAuditNumber;
    },
    [apiFetch, nextAuditNumber]
  );

  const availableYears = useMemo(() => {
    const currentYr = String(new Date().getFullYear());
    const set = new Set<string>([currentYr]);
    (state?.audits ?? []).forEach((a) => {
      const yr = (a.auditDate || '').slice(0, 4);
      if (/^\d{4}$/.test(yr)) set.add(yr);
    });
    return Array.from(set).sort((a, b) => b.localeCompare(a));
  }, [state?.audits]);

  const filteredAudits = useMemo(() => {
    const all = state?.audits ?? [];
    const now = new Date();
    const curMonth = now.getMonth();
    const curQuarter = Math.floor(curMonth / 3);
    const curSemester = curMonth < 6 ? 0 : 1;

    return all.filter((a) => {
      const dateStr = a.auditDate || '';
      const yr = dateStr.slice(0, 4);
      if (selectedYear !== 'ALL' && yr !== selectedYear) return false;
      if (periodFilter === 'all' || periodFilter === 'year') return true;
      const monthIdx = parseInt(dateStr.slice(5, 7), 10) - 1;
      if (!Number.isFinite(monthIdx)) return true;
      if (periodFilter === 'month') return monthIdx === curMonth;
      if (periodFilter === 'quarter') return Math.floor(monthIdx / 3) === curQuarter;
      if (periodFilter === 'semester') return (monthIdx < 6 ? 0 : 1) === curSemester;
      return true;
    });
  }, [periodFilter, selectedYear, state?.audits]);

  return (
    <PpiContext.Provider
      value={{
        authStatus,
        currentUser,
        state,
        filteredAudits,
        availableYears,
        selectedYear,
        periodFilter,
        nextAuditNumber,
        loadingState,
        syncingGas,
        activeGasUrl,
        activePage,
        editingAudit,
        navFilterPreset,
        smartSearchOpen,
        toasts,
        setSelectedYear,
        setPeriodFilter,
        setActivePage,
        navigateWithFilter,
        clearNavFilterPreset,
        setEditingAudit,
        setSmartSearchOpen,
        setActiveGasUrl,
        updateCurrentUser: setCurrentUser,
        updateSettingsLocal,
        replaceStateLocal,
        notify,
        dismissToast,
        refreshState,
        triggerQuickSync,
        bootstrapAdmin,
        loginWithGoogle,
        loginWithPin,
        login,
        logout,
        apiFetch,
        getNextAuditNumberForDate,
      }}
    >
      {children}
    </PpiContext.Provider>
  );
};

export function usePpiStore() {
  const ctx = useContext(PpiContext);
  if (!ctx) throw new Error('usePpiStore must be used inside PpiProvider');
  return ctx;
}
