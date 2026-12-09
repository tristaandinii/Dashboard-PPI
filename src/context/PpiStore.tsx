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

export interface ToastNotice {
  id: string;
  type: 'success' | 'error' | 'info';
  message: string;
}

interface AuthStatusInfo {
  loading: boolean;
  needsInitialSetup: boolean;
  hospitalName: string;
  appName: string;
  logoDataUrl: string;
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
  updateCurrentUser: (user: UserAccount) => void;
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
    hospitalName: 'Mayapada Hospital Kuningan',
    appName: 'Dashboard Audit Supervisi PPI',
    logoDataUrl: '',
  });
  const [currentUser, setCurrentUser] = useState<UserAccount | null>(null);
  const [state, setState] = useState<FullAppState | null>(null);
  const [nextAuditNumber, setNextAuditNumber] = useState<string>('');
  const [loadingState, setLoadingState] = useState(false);
  const [syncingGas, setSyncingGas] = useState(false);
  const [activePage, setActivePageState] = useState<NavPage>('dashboard');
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

  const loadAuthStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/status');
      const json = await res.json();
      setAuthStatus({
        loading: false,
        needsInitialSetup: Boolean(json.needsInitialSetup),
        hospitalName: json.hospitalName || 'Mayapada Hospital Kuningan',
        appName: json.appName || 'Dashboard Audit Supervisi PPI',
        logoDataUrl: json.logoDataUrl || '',
      });
    } catch {
      setAuthStatus((prev) => ({ ...prev, loading: false }));
    }
  }, []);

  useEffect(() => {
    void loadAuthStatus();
  }, [loadAuthStatus]);

  const apiFetch = useCallback(
    async <T = Record<string, unknown>>(
      path: string,
      options: RequestInit = {}
    ): Promise<{ ok: boolean; data?: T; error?: string }> => {
      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          ...(options.headers as Record<string, string> | undefined),
        };
        if (tokenRef.current) {
          headers.Authorization = `Bearer ${tokenRef.current}`;
        }
        const res = await fetch(path, { ...options, headers });
        const json = await res.json().catch(() => ({}));
        if (res.status === 401 && tokenRef.current) {
          tokenRef.current = null;
          setCurrentUser(null);
          setState(null);
          notify('error', json.error || 'Sesi berakhir. Silakan login kembali.');
          return { ok: false, error: json.error || 'Unauthorized' };
        }
        if (!res.ok || json.ok === false) {
          return { ok: false, error: json.error || `Permintaan gagal (${res.status}).` };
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

  const refreshState = useCallback(async () => {
    if (!tokenRef.current) return;
    setLoadingState(true);
    const res = await apiFetch<{ ok: true; data: FullAppState; nextAuditNumber: string }>('/api/state');
    setLoadingState(false);
    if (res.ok && res.data) {
      setState(res.data.data);
      setNextAuditNumber(res.data.nextAuditNumber || '');
      const settings: AppSettings | undefined = res.data.data.settings;
      if (settings) {
        setAuthStatus((prev) => ({
          ...prev,
          hospitalName: settings.hospitalName,
          appName: settings.appName,
          logoDataUrl: settings.logoDataUrl,
        }));
      }
    } else if (res.error) {
      notify('error', res.error);
    }
  }, [apiFetch, notify]);

  const triggerQuickSync = useCallback(async () => {
    if (!state?.settings.gasWebAppUrl) {
      await refreshState();
      notify('info', 'Data lokal diperbarui. Hubungkan URL Google Apps Script di menu Admin & Pengaturan untuk sinkronisasi Google Sheets.');
      return;
    }
    setSyncingGas(true);
    const res = await apiFetch<{ ok: true; message: string; state?: FullAppState }>('/api/gas/sync', {
      method: 'POST',
      body: JSON.stringify({ action: 'push' }),
    });
    setSyncingGas(false);
    if (res.ok && res.data) {
      if (res.data.state) setState(res.data.state);
      else await refreshState();
      notify('success', res.data.message || 'Sinkronisasi Google Sheets berhasil.');
    } else {
      notify('error', res.error || 'Sinkronisasi Google Sheets gagal.');
      await refreshState();
    }
  }, [apiFetch, notify, refreshState, state?.settings.gasWebAppUrl]);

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
    if (tokenRef.current) {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    }
    tokenRef.current = null;
    setCurrentUser(null);
    setState(null);
    setEditingAudit(null);
    setNavFilterPreset(null);
    setActivePageState('dashboard');
    await loadAuthStatus();
    notify('info', 'Anda telah keluar dari sistem.');
  }, [apiFetch, loadAuthStatus, notify]);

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
        updateCurrentUser: setCurrentUser,
        notify,
        dismissToast,
        refreshState,
        triggerQuickSync,
        bootstrapAdmin,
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
