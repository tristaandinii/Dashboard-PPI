import React, { useEffect, useState } from 'react';
import { Eye, EyeOff, Lock, ShieldCheck, User, Mail, ArrowRight } from 'lucide-react';
import { usePpiStore } from '../../context/PpiStore';
import { MayapadaLogo } from '../MayapadaLogo';

const SAVED_USERNAME_KEY = 'mhk_ppi_last_username';

export const PpiLoginScreen: React.FC = () => {
  const { authStatus, login, bootstrapAdmin } = usePpiStore();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [showPassword, setShowPassword] = useState(false);

  // First-run Super Admin setup fields
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  useEffect(() => {
    try {
      const remembered = window.localStorage.getItem(SAVED_USERNAME_KEY);
      if (remembered) setUsername(remembered);
    } catch {
      // ignore storage restrictions
    }
  }, []);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    setSubmitting(true);
    const res = await login(username.trim(), password, rememberMe);
    setSubmitting(false);
    if (res.ok) {
      try {
        if (rememberMe) window.localStorage.setItem(SAVED_USERNAME_KEY, username.trim());
        else window.localStorage.removeItem(SAVED_USERNAME_KEY);
      } catch {
        // ignore
      }
    } else {
      setErrorMsg(res.error || 'Username atau password salah.');
    }
  };

  const handleBootstrap = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    if (password.length < 8) {
      setErrorMsg('Password Super Admin minimal 8 karakter.');
      return;
    }
    if (password !== confirmPassword) {
      setErrorMsg('Konfirmasi password tidak cocok.');
      return;
    }
    setSubmitting(true);
    const res = await bootstrapAdmin({
      username: username.trim(),
      fullName: fullName.trim(),
      email: email.trim(),
      password,
    });
    setSubmitting(false);
    if (!res.ok) {
      setErrorMsg(res.error || 'Gagal mengaktifkan akun Super Admin.');
    }
  };

  return (
    <div className="min-h-screen relative overflow-hidden flex items-center justify-center px-4 py-10">
      {/* Ambient Liquid Glass gradient blobs */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 overflow-hidden"
      >
        <div className="absolute -top-28 -left-24 w-[420px] h-[420px] rounded-full bg-[#1687B8]/22 blur-[100px]" />
        <div className="absolute top-1/3 -right-24 w-[440px] h-[440px] rounded-full bg-[#36C99B]/24 blur-[110px]" />
        <div className="absolute -bottom-32 left-1/3 w-[380px] h-[380px] rounded-full bg-[#064B78]/16 blur-[100px]" />
      </div>

      <div className="relative z-10 w-full max-w-[440px]">
        <div className="glass-header p-7 sm:p-9">
          {/* Header Branding */}
          <div className="flex flex-col items-center text-center mb-7">
            <MayapadaLogo variant="full" customLogoUrl={authStatus.logoDataUrl} className="mb-5" />
            <h1 className="text-xl sm:text-[22px] font-extrabold tracking-tight text-[#064B78] font-display">
              AUDIT SUPERVISI PPI
            </h1>
            <p className="text-xs sm:text-[13px] font-medium text-[#159D98] mt-1">
              Infection Prevention and Control
            </p>
            <p className="text-xs text-[#78909C] mt-1">
              {authStatus.hospitalName || 'Mayapada Hospital Kuningan'}
            </p>
          </div>

          {authStatus.loading ? (
            <div className="py-10 text-center text-sm text-[#78909C]">
              Memeriksa status autentikasi...
            </div>
          ) : authStatus.needsInitialSetup ? (
            <form onSubmit={handleBootstrap} className="space-y-4">
              <div className="rounded-[16px] bg-[#1687B8]/10 border border-[#1687B8]/20 px-4 py-3 text-xs text-[#064B78] leading-relaxed">
                <span className="font-bold">Aktivasi Pertama Kali:</span> Buat akun <strong>Super Admin</strong> Komite PPI untuk mulai mengelola pengguna, unit, checklist, dan Google Sheets.
              </div>

              {errorMsg && (
                <div className="rounded-[14px] bg-[#F04452]/10 border border-[#F04452]/25 px-3.5 py-2.5 text-xs font-medium text-[#C81E2B]">
                  {errorMsg}
                </div>
              )}

              <div>
                <label className="block text-xs font-semibold text-[#163B55] mb-1.5">Nama Lengkap Super Admin</label>
                <div className="relative">
                  <ShieldCheck className="w-4 h-4 text-[#78909C] absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Contoh: dr. Siti Rahma, IPCN"
                    className="glass-input w-full pl-10 pr-3.5 py-2.5 text-sm"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-semibold text-[#163B55] mb-1.5">Username</label>
                  <div className="relative">
                    <User className="w-4 h-4 text-[#78909C] absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      required
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="admin.ppi"
                      className="glass-input w-full pl-10 pr-3 py-2.5 text-sm"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-semibold text-[#163B55] mb-1.5">Email (Opsional)</label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-[#78909C] absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="ppi@mayapada.com"
                      className="glass-input w-full pl-10 pr-3 py-2.5 text-sm"
                    />
                  </div>
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#163B55] mb-1.5">Password (min. 8 karakter)</label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-[#78909C] absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Buat password kuat"
                    className="glass-input w-full pl-10 pr-10 py-2.5 text-sm"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-[#78909C] hover:text-[#064B78]"
                    aria-label="Tampilkan atau sembunyikan password"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#163B55] mb-1.5">Konfirmasi Password</label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-[#78909C] absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Ulangi password"
                    className="glass-input w-full pl-10 pr-3.5 py-2.5 text-sm"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="glass-btn-primary w-full py-3 px-5 text-sm font-bold mt-2 disabled:opacity-60"
              >
                <span>{submitting ? 'Mengaktifkan...' : 'Aktifkan Super Admin & Masuk'}</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>
          ) : (
            <form onSubmit={handleLogin} className="space-y-4">
              {errorMsg && (
                <div className="rounded-[14px] bg-[#F04452]/10 border border-[#F04452]/25 px-3.5 py-2.5 text-xs font-medium text-[#C81E2B]">
                  {errorMsg}
                </div>
              )}

              <div>
                <label className="block text-xs font-semibold text-[#163B55] mb-1.5">Username</label>
                <div className="relative">
                  <User className="w-4 h-4 text-[#78909C] absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    required
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="Masukkan username"
                    className="glass-input w-full pl-10 pr-3.5 py-2.5 text-sm"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#163B55] mb-1.5">Password</label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-[#78909C] absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Masukkan password"
                    className="glass-input w-full pl-10 pr-11 py-2.5 text-sm"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-[#78909C] hover:text-[#064B78] p-1"
                    aria-label="Tampilkan atau sembunyikan password"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <div className="flex items-center justify-between pt-0.5">
                <label className="inline-flex items-center gap-2 text-xs font-medium text-[#163B55] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={rememberMe}
                    onChange={(e) => setRememberMe(e.target.checked)}
                    className="w-4 h-4 rounded border-[#064B78]/25 accent-[#159D98]"
                  />
                  <span>Remember Me</span>
                </label>
                <span className="text-[11px] text-[#78909C]">
                  Akses 4 Role RBAC
                </span>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="glass-btn-primary w-full py-3 px-5 text-sm font-bold mt-1 disabled:opacity-60"
              >
                <span>{submitting ? 'Memverifikasi...' : 'Masuk ke Dashboard'}</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>
          )}

          <div className="mt-7 pt-4 border-t border-[#064B78]/10 text-center">
            <p className="text-[11px] text-[#78909C]">
              © {new Date().getFullYear()} Mayapada Hospital Kuningan · Komite PPI
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
