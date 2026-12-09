import 'dotenv/config';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  appendLog,
  generateAuditNumber,
  getAllowedGoogleEmails,
  getSessionRecord,
  hashPassword,
  isSessionTokenRevoked,
  loadDatabase,
  revokeSessionsByUserId,
  revokeSessionToken,
  sanitizeUser,
  saveDatabase,
  saveSessionRecord,
  verifyAccessPin,
  verifyPassword,
  type PersistedDatabase,
  type StoredUser,
} from './store.ts';
import {
  isAdminRole,
  normalizeAnswer,
  type AuditDetailItem,
  type AuditRecord,
  type AuditShift,
  type AuditStatus,
  type DigitalSignatureRecord,
  type FollowUpStatus,
  type MasterCategory,
  type MasterChecklistItem,
  type MasterUnit,
  type UserRole,
} from '../src/types/ppi.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..');
const IS_VERCEL = Boolean(process.env.VERCEL);

const SESSION_COOKIE_NAME = 'mhk_ppi_session';
const SETTINGS_COOKIE_NAME = 'mhk_ppi_cfg';
const SESSION_TTL_STANDARD_MS = 1000 * 60 * 60 * 12; // 12 hours
const SESSION_TTL_REMEMBER_MS = 1000 * 60 * 60 * 24 * 7; // 7 days
const SETTINGS_COOKIE_MAX_AGE_SEC = 60 * 60 * 24 * 365; // 1 year

// Load Firebase web config for server-side Google ID token verification (public client config)
interface FirebaseClientConfig {
  apiKey?: string;
  projectId?: string;
  appId?: string;
}

function loadFirebaseClientConfig(): FirebaseClientConfig {
  const candidates = [
    path.resolve(PROJECT_ROOT, 'firebase-applet-config.json'),
    path.resolve(process.cwd(), 'firebase-applet-config.json'),
  ];
  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) {
        return JSON.parse(fs.readFileSync(candidate, 'utf-8')) as FirebaseClientConfig;
      }
    } catch {
      // try next
    }
  }
  return {};
}

const firebaseClientConfig = loadFirebaseClientConfig();
const RUNTIME_RANDOM_SECRET = crypto.randomBytes(32).toString('hex');

function getSessionSigningSecret(): string {
  const envSecret = (process.env.SESSION_SECRET || '').trim();
  if (envSecret) return envSecret;
  if (IS_VERCEL) {
    // Deterministic across serverless instances of the same Vercel project/deployment
    const seed =
      process.env.VERCEL_PROJECT_ID ||
      process.env.VERCEL_GIT_REPO_ID ||
      firebaseClientConfig.appId ||
      'mhk-ppi-vercel-runtime';
    const scope = process.env.VERCEL_ENV || 'production';
    return crypto.createHmac('sha256', seed).update(`mhk-ppi-session:${scope}`).digest('hex');
  }
  return RUNTIME_RANDOM_SECRET;
}

interface SignedSessionPayload {
  jti: string;
  uid: string;
  u: string;
  fn: string;
  r: UserRole;
  un: string;
  em: string;
  ap?: 'google' | 'pin' | 'password';
  av?: string;
  iat: number;
  exp: number;
}

function parseCookies(cookieHeader?: string): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key) {
      try {
        result[key] = decodeURIComponent(val);
      } catch {
        result[key] = val;
      }
    }
  }
  return result;
}

function isSecureRequest(req: Request): boolean {
  if (req.secure || IS_VERCEL) return true;
  const proto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
  return proto.includes('https');
}

function setSessionCookie(req: Request, res: Response, token: string, ttlMs: number): void {
  const maxAgeSec = Math.max(60, Math.floor(ttlMs / 1000));
  const attrs = isSecureRequest(req)
    ? `Path=/; Max-Age=${maxAgeSec}; HttpOnly; Secure; SameSite=None; Partitioned`
    : `Path=/; Max-Age=${maxAgeSec}; HttpOnly; SameSite=Lax`;
  res.append('Set-Cookie', `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; ${attrs}`);
}

function clearSessionCookie(req: Request, res: Response): void {
  const attrs = isSecureRequest(req)
    ? 'Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=None; Partitioned'
    : 'Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax';
  res.append('Set-Cookie', `${SESSION_COOKIE_NAME}=; ${attrs}`);
}

interface SignedSettingsCookiePayload {
  hn?: string;
  ha?: string;
  an?: string;
  apl?: string;
  ct?: number;
  gas?: string;
  sn?: string;
  su?: string;
  as?: boolean;
  lsa?: string;
  lss?: 'idle' | 'syncing' | 'success' | 'error';
  lsm?: string;
  ua: number;
}

function setSettingsCookie(req: Request, res: Response, settings: PersistedDatabase['settings']): void {
  const payload: SignedSettingsCookiePayload = {
    hn: (settings.hospitalName || '').slice(0, 140),
    ha: (settings.hospitalAddress || '').slice(0, 240),
    an: (settings.appName || '').slice(0, 120),
    apl: (settings.auditPeriodLabel || '').slice(0, 80),
    ct: settings.complianceTarget,
    gas: (settings.gasWebAppUrl || '').slice(0, 1200),
    sn: (settings.spreadsheetName || '').slice(0, 120),
    su: (settings.spreadsheetUrl || '').slice(0, 1200),
    as: Boolean(settings.autoSyncGas),
    lsa: settings.lastGasSyncAt || undefined,
    lss: settings.lastGasSyncStatus || 'idle',
    lsm: (settings.lastGasSyncMessage || '').slice(0, 180) || undefined,
    ua: settings.updatedAt || Date.now(),
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf-8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSigningSecret())
    .update(`cfg:${encoded}`)
    .digest('base64url');
  const value = `v1.${encoded}.${sig}`;
  if (value.length > 3800) return;
  const attrs = isSecureRequest(req)
    ? `Path=/; Max-Age=${SETTINGS_COOKIE_MAX_AGE_SEC}; HttpOnly; Secure; SameSite=None; Partitioned`
    : `Path=/; Max-Age=${SETTINGS_COOKIE_MAX_AGE_SEC}; HttpOnly; SameSite=Lax`;
  res.append('Set-Cookie', `${SETTINGS_COOKIE_NAME}=${encodeURIComponent(value)}; ${attrs}`);
}

function rehydrateSettingsFromCookie(req: Request, db: PersistedDatabase): void {
  const cookies = parseCookies(req.headers.cookie);
  const raw = cookies[SETTINGS_COOKIE_NAME];
  if (!raw) return;
  const parts = raw.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return;
  const [, encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', getSessionSigningSecret())
    .update(`cfg:${encoded}`)
    .digest('base64url');
  try {
    const a = Buffer.from(sig, 'utf-8');
    const b = Buffer.from(expectedSig, 'utf-8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return;
  } catch {
    return;
  }

  let parsed: SignedSettingsCookiePayload;
  try {
    parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8')) as SignedSettingsCookiePayload;
  } catch {
    return;
  }

  const cookieUpdatedAt = typeof parsed.ua === 'number' && Number.isFinite(parsed.ua) ? parsed.ua : 0;
  const dbUpdatedAt = typeof db.settings.updatedAt === 'number' && Number.isFinite(db.settings.updatedAt) ? db.settings.updatedAt : 0;
  if (cookieUpdatedAt <= dbUpdatedAt) return;

  db.settings = {
    ...db.settings,
    hospitalName: parsed.hn || db.settings.hospitalName,
    hospitalAddress: parsed.ha ?? db.settings.hospitalAddress,
    appName: parsed.an || db.settings.appName,
    auditPeriodLabel: parsed.apl ?? db.settings.auditPeriodLabel,
    complianceTarget:
      typeof parsed.ct === 'number' && Number.isFinite(parsed.ct) ? parsed.ct : db.settings.complianceTarget,
    gasWebAppUrl: parsed.gas !== undefined ? parsed.gas : db.settings.gasWebAppUrl,
    spreadsheetName: parsed.sn !== undefined ? parsed.sn : db.settings.spreadsheetName,
    spreadsheetUrl: parsed.su !== undefined ? parsed.su : db.settings.spreadsheetUrl,
    autoSyncGas: parsed.as !== undefined ? Boolean(parsed.as) : db.settings.autoSyncGas,
    lastGasSyncAt: parsed.lsa ?? db.settings.lastGasSyncAt,
    lastGasSyncStatus: parsed.lss ?? db.settings.lastGasSyncStatus,
    lastGasSyncMessage: parsed.lsm ?? db.settings.lastGasSyncMessage,
    updatedAt: cookieUpdatedAt,
  };
  saveDatabase(db);
}

function createSessionToken(
  user: StoredUser,
  authMethod: 'google' | 'pin' | 'password',
  rememberMe = false
): { token: string; ttlMs: number } {
  const ttlMs = rememberMe ? SESSION_TTL_REMEMBER_MS : SESSION_TTL_STANDARD_MS;
  const now = Date.now();
  const expiresAt = now + ttlMs;
  const payload: SignedSessionPayload = {
    jti: crypto.randomBytes(16).toString('hex'),
    uid: user.id,
    u: user.username,
    fn: user.fullName,
    r: user.role,
    un: user.unit,
    em: user.email,
    ap: authMethod,
    av: user.avatarUrl || '',
    iat: now,
    exp: expiresAt,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf-8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSigningSecret())
    .update(encoded)
    .digest('base64url');
  const token = `v1.${encoded}.${sig}`;
  saveSessionRecord(token, user.id, authMethod, expiresAt);
  return { token, ttlMs };
}

const ADMIN_ROLES: UserRole[] = ['super_admin', 'admin'];
const AUDITOR_AND_UP: UserRole[] = ['super_admin', 'admin', 'auditor'];
const VALID_ROLES: UserRole[] = ['super_admin', 'admin', 'auditor', 'viewer'];

function verifySessionToken(token: string): StoredUser | null {
  if (!token || token.length < 24) return null;
  if (isSessionTokenRevoked(token)) return null;

  const parts = token.split('.');
  if (parts.length === 3 && parts[0] === 'v1') {
    const [, encoded, sig] = parts;
    const expectedSig = crypto
      .createHmac('sha256', getSessionSigningSecret())
      .update(encoded)
      .digest('base64url');
    try {
      const a = Buffer.from(sig, 'utf-8');
      const b = Buffer.from(expectedSig, 'utf-8');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return null;
      }
    } catch {
      return null;
    }

    let payload: SignedSessionPayload;
    try {
      payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8')) as SignedSessionPayload;
    } catch {
      return null;
    }

    if (!payload?.uid || typeof payload.exp !== 'number' || Date.now() > payload.exp) {
      return null;
    }
    if (!VALID_ROLES.includes(payload.r)) {
      return null;
    }

    // On stateful non-Vercel servers, also require session record presence so revocations/restarts are enforced
    if (!IS_VERCEL) {
      const rec = getSessionRecord(token);
      if (!rec) return null;
    }

    // Extra defense-in-depth: re-verify Google whitelist on Google sessions
    if (payload.ap === 'google') {
      const allowed = getAllowedGoogleEmails();
      if (!payload.em || !allowed.has(payload.em.trim().toLowerCase())) {
        return null;
      }
    }

    const db = loadDatabase();
    const existing = db.users.find((u) => u.id === payload.uid);
    if (existing) {
      return existing.active ? existing : null;
    }

    // Cold Vercel serverless container: rehydrate verified user from server-signed token claims
    if (IS_VERCEL) {
      const { hash, salt } = hashPassword(crypto.randomBytes(32).toString('hex'));
      const hydrated: StoredUser = {
        id: payload.uid,
        username: payload.u || 'ppi.user',
        fullName: payload.fn || 'Pengguna PPI',
        role: payload.r,
        unit: payload.un || 'Komite PPI',
        email: payload.em || '',
        active: true,
        createdAt: new Date(payload.iat || Date.now()).toISOString(),
        lastLoginAt: new Date().toISOString(),
        authProvider: payload.ap,
        avatarUrl: payload.av || undefined,
        passwordHash: hash,
        passwordSalt: salt,
      };
      db.users.push(hydrated);
      saveDatabase(db);
      return hydrated;
    }

    return null;
  }

  // Fallback for legacy opaque tokens stored in local session store
  const session = getSessionRecord(token);
  if (!session) return null;
  const db = loadDatabase();
  const user = db.users.find((u) => u.id === session.userId && u.active);
  return user ?? null;
}

function extractRequestToken(req: Request): { token: string; viaCookie: boolean } {
  const authHeader = req.headers.authorization || '';
  if (authHeader.startsWith('Bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return { token: bearer, viaCookie: false };
  }
  const cookies = parseCookies(req.headers.cookie);
  const cookieTok = cookies[SESSION_COOKIE_NAME] || '';
  if (cookieTok) return { token: cookieTok, viaCookie: true };
  return { token: '', viaCookie: false };
}

function isSameOriginMutationAllowed(req: Request): boolean {
  if (String(req.headers['x-requested-with'] || '').toLowerCase() === 'xmlhttprequest') {
    return true;
  }
  const origin = req.headers.origin;
  if (!origin) return false;
  try {
    const originHost = new URL(origin).host.toLowerCase();
    const expectedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '')
      .split(',')[0]
      .trim()
      .toLowerCase();
    return Boolean(expectedHost) && originHost === expectedHost;
  } catch {
    return false;
  }
}

interface RateLimitEntry {
  failures: number;
  lockCount: number;
  lockedUntil: number;
  lastAttemptAt: number;
}

const loginRateLimits = new Map<string, RateLimitEntry>();
const PIN_MAX_FAILURES = 3;
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;

function getRateLimitKey(req: Request, scope: 'pin' | 'password'): string {
  const forwarded = String(req.headers['x-forwarded-for'] || '')
    .split(',')[0]
    .trim();
  const ip = forwarded || req.ip || req.socket?.remoteAddress || 'unknown';
  return `${scope}:${ip}`;
}

function checkRateLimit(key: string): { locked: boolean; retryAfterSeconds: number; lockedUntil: number } {
  const now = Date.now();
  const entry = loginRateLimits.get(key);
  if (!entry) return { locked: false, retryAfterSeconds: 0, lockedUntil: 0 };
  if (entry.lockedUntil > now) {
    return {
      locked: true,
      retryAfterSeconds: Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000)),
      lockedUntil: entry.lockedUntil,
    };
  }
  if (now - entry.lastAttemptAt > RATE_LIMIT_WINDOW_MS) {
    loginRateLimits.delete(key);
  }
  return { locked: false, retryAfterSeconds: 0, lockedUntil: 0 };
}

function recordFailedLoginAttempt(key: string, maxFailures = PIN_MAX_FAILURES): {
  locked: boolean;
  retryAfterSeconds: number;
  lockedUntil: number;
  remainingAttempts: number;
} {
  const now = Date.now();
  const prev = loginRateLimits.get(key);
  const entry: RateLimitEntry =
    prev && now - prev.lastAttemptAt <= RATE_LIMIT_WINDOW_MS
      ? prev
      : { failures: 0, lockCount: 0, lockedUntil: 0, lastAttemptAt: now };

  entry.failures += 1;
  entry.lastAttemptAt = now;

  if (entry.failures >= maxFailures) {
    entry.lockCount += 1;
    entry.failures = 0;
    const lockoutSeconds = entry.lockCount === 1 ? 30 : entry.lockCount === 2 ? 60 : 120;
    entry.lockedUntil = now + lockoutSeconds * 1000;
    loginRateLimits.set(key, entry);
    return {
      locked: true,
      retryAfterSeconds: lockoutSeconds,
      lockedUntil: entry.lockedUntil,
      remainingAttempts: 0,
    };
  }

  loginRateLimits.set(key, entry);
  return {
    locked: false,
    retryAfterSeconds: 0,
    lockedUntil: 0,
    remainingAttempts: Math.max(0, maxFailures - entry.failures),
  };
}

function clearRateLimit(key: string): void {
  loginRateLimits.delete(key);
}

interface VerifiedGoogleProfile {
  email: string;
  name: string;
  picture: string;
}

async function verifyGoogleTokensServerSide(
  accessToken: string,
  idToken: string
): Promise<{ ok: true; profile: VerifiedGoogleProfile } | { ok: false; error: string }> {
  let accessProfile: VerifiedGoogleProfile | null = null;
  let idProfile: VerifiedGoogleProfile | null = null;

  if (accessToken) {
    try {
      const resp = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
        method: 'GET',
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (resp.ok) {
        const info = (await resp.json()) as {
          email?: string;
          email_verified?: boolean;
          name?: string;
          picture?: string;
        };
        if (info.email && info.email_verified === true) {
          accessProfile = {
            email: info.email.trim().toLowerCase(),
            name: (info.name || info.email.split('@')[0] || 'Pengguna Google').trim(),
            picture: typeof info.picture === 'string' && info.picture.startsWith('https://') ? info.picture : '',
          };
        }
      }
    } catch {
      // Fall through to idToken check if available
    }
  }

  if (idToken && firebaseClientConfig.apiKey) {
    try {
      const resp = await fetch(
        `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(firebaseClientConfig.apiKey)}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ idToken }),
        }
      );
      if (resp.ok) {
        const payload = (await resp.json()) as {
          users?: Array<{
            email?: string;
            emailVerified?: boolean;
            displayName?: string;
            photoUrl?: string;
            providerUserInfo?: Array<{ providerId?: string }>;
          }>;
        };
        const account = payload.users?.[0];
        const hasGoogleProvider = Array.isArray(account?.providerUserInfo)
          ? account!.providerUserInfo.some((p) => p.providerId === 'google.com')
          : false;
        if (account?.email && account.emailVerified === true && hasGoogleProvider) {
          idProfile = {
            email: account.email.trim().toLowerCase(),
            name: (account.displayName || account.email.split('@')[0] || 'Pengguna Google').trim(),
            picture:
              typeof account.photoUrl === 'string' && account.photoUrl.startsWith('https://')
                ? account.photoUrl
                : '',
          };
        }
      }
    } catch {
      // Ignore network failure if accessToken succeeded
    }
  }

  if (accessProfile && idProfile && accessProfile.email !== idProfile.email) {
    return { ok: false, error: 'Token Google tidak konsisten. Silakan login ulang.' };
  }

  const verified = accessProfile || idProfile;
  if (!verified) {
    return {
      ok: false,
      error: 'Verifikasi token Google gagal atau email belum terverifikasi. Silakan login kembali.',
    };
  }

  return { ok: true, profile: verified };
}

interface AuthedRequest extends Request {
  authUser?: StoredUser;
  authToken?: string;
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const { token, viaCookie } = extractRequestToken(req);
  if (!token) {
    return res.status(401).json({ ok: false, error: 'Sesi tidak ditemukan. Silakan login kembali.' });
  }
  if (viaCookie && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method.toUpperCase())) {
    if (!isSameOriginMutationAllowed(req)) {
      return res.status(403).json({ ok: false, error: 'Permintaan lintas origin tidak diizinkan.' });
    }
  }
  const user = verifySessionToken(token);
  if (!user) {
    return res.status(401).json({ ok: false, error: 'Sesi telah berakhir atau tidak valid. Silakan login ulang.' });
  }
  req.authUser = user;
  req.authToken = token;
  next();
}

function requireRole(roles: UserRole[]) {
  return (req: AuthedRequest, res: Response, next: NextFunction) => {
    if (!req.authUser || !roles.includes(req.authUser.role)) {
      return res.status(403).json({
        ok: false,
        error: 'Akses ditolak. Peran akun Anda tidak memiliki kewenangan untuk tindakan ini.',
      });
    }
    next();
  };
}

const ALLOWED_GAS_HOSTS = new Set(['script.google.com', 'script.googleusercontent.com']);

function normalizeSafeHttpUrl(rawUrl: string, maxLen = 2000): { ok: true; value: string } | { ok: false; error: string } {
  const cleaned = rawUrl.trim().replace(/^["']+|["']+$/g, '').trim().slice(0, maxLen);
  if (!cleaned) {
    return { ok: true, value: '' };
  }
  if (/^(javascript|data|vbscript|file):/i.test(cleaned)) {
    return { ok: false, error: 'Protokol tautan tidak diizinkan. Gunakan tautan https:// atau http://.' };
  }
  const withProtocol = /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
  try {
    const parsed = new URL(withProtocol);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { ok: false, error: 'Tautan wajib menggunakan protokol https:// atau http://.' };
    }
    if (!parsed.hostname || !parsed.hostname.includes('.')) {
      return { ok: false, error: 'Format tautan tidak valid. Contoh: https://docs.google.com/spreadsheets/d/...' };
    }
    return { ok: true, value: parsed.toString() };
  } catch {
    return { ok: false, error: 'Format tautan tidak valid. Pastikan URL lengkap dan benar.' };
  }
}

function validateAppsScriptUrl(rawUrl: string): { ok: true; url: URL } | { ok: false; error: string } {
  const normalized = normalizeSafeHttpUrl(rawUrl, 2000);
  if (!normalized.ok || !normalized.value) {
    return { ok: false, error: 'Format URL Google Apps Script tidak valid.' };
  }
  try {
    const parsed = new URL(normalized.value);
    if (parsed.protocol !== 'https:') {
      return { ok: false, error: 'URL Google Apps Script wajib menggunakan protokol HTTPS.' };
    }
    if (!ALLOWED_GAS_HOSTS.has(parsed.hostname)) {
      return {
        ok: false,
        error: 'Sinkronisasi otomatis memerlukan URL resmi Google Apps Script (https://script.google.com/macros/s/.../exec).',
      };
    }
    return { ok: true, url: parsed };
  } catch {
    return { ok: false, error: 'Format URL Google Apps Script tidak valid.' };
  }
}

function validateSpreadsheetUrl(rawUrl: string): string {
  const normalized = normalizeSafeHttpUrl(rawUrl, 2000);
  return normalized.ok ? normalized.value : '';
}

function validateImageDataUrl(value: unknown, maxBytes = 4 * 1024 * 1024): string {
  if (typeof value !== 'string' || !value.trim()) return '';
  const trimmed = value.trim();
  const allowedPrefixes = ['data:image/png;base64,', 'data:image/jpeg;base64,', 'data:image/webp;base64,'];
  if (!allowedPrefixes.some((p) => trimmed.startsWith(p))) {
    return '';
  }
  if (trimmed.length > maxBytes) {
    return '';
  }
  return trimmed;
}

function sanitizeText(value: unknown, maxLen = 500): string {
  if (typeof value !== 'string') return '';
  return value.trim().slice(0, maxLen);
}

function computeComplianceMetrics(details: AuditDetailItem[], findingsSummary: string) {
  const totalCompliant = details.filter((d) => d.answer === 'Patuh').length;
  const totalNonCompliant = details.filter((d) => d.answer === 'Tidak Patuh').length;
  const totalNeedsImprovement = details.filter((d) => d.answer === 'Perlu Perbaikan').length;

  if (details.length > 0) {
    const totalApplicable = totalCompliant + totalNonCompliant + totalNeedsImprovement;
    const complianceRate =
      totalApplicable > 0 ? Math.round((totalCompliant / totalApplicable) * 1000) / 10 : 0;
    return {
      totalCompliant,
      totalFindings: totalNonCompliant,
      totalNeedsImprovement,
      totalApplicable,
      complianceRate,
    };
  }

  return {
    totalCompliant: 0,
    totalFindings: findingsSummary ? 1 : 0,
    totalNeedsImprovement: 0,
    totalApplicable: findingsSummary ? 1 : 0,
    complianceRate: 0,
  };
}

function buildPublicState(db: PersistedDatabase, requester: StoredUser) {
  const isAdmin = isAdminRole(requester.role);
  return {
    users: isAdmin
      ? db.users.map(sanitizeUser)
      : db.users.map((u) => ({
          id: u.id,
          username: u.username,
          fullName: u.fullName,
          role: u.role,
          unit: u.unit,
          email: '',
          active: u.active,
          createdAt: u.createdAt,
        })),
    units: db.units,
    categories: db.categories,
    checklists: db.checklists,
    audits: db.audits,
    logs: isAdmin ? db.logs : db.logs.filter((l) => l.userId === requester.id).slice(0, 60),
    settings: db.settings,
  };
}

function buildGasPayload(db: PersistedDatabase) {
  const dataAuditRows = db.audits.map((a) => ({
    id: a.id,
    auditNumber: a.auditNumber,
    auditDate: a.auditDate,
    auditTime: a.auditTime || '',
    shift: a.shift || '',
    auditorId: a.auditorId,
    auditorName: a.auditorName,
    unitId: a.unitId,
    unitName: a.unitName,
    auditedStaffName: a.auditedStaffName,
    categoryId: a.categoryId,
    categoryName: a.categoryName,
    status: a.status,
    notes: a.notes || '',
    findingsSummary: a.findingsSummary,
    recommendation: a.recommendation,
    photoDataUrl: a.photoDataUrl || '',
    photoCaption: a.photoCaption || '',
    repairNotes: a.repairNotes || '',
    repairPhotoDataUrl: a.repairPhotoDataUrl || '',
    repairPhotoCaption: a.repairPhotoCaption || '',
    totalApplicable: a.totalApplicable,
    totalCompliant: a.totalCompliant,
    totalFindings: a.totalFindings,
    totalNeedsImprovement: a.totalNeedsImprovement,
    complianceRate: a.complianceRate,
    followUpStatus: a.followUpStatus,
    createdAt: a.createdAt,
    updatedAt: a.updatedAt,
  }));

  const detailAuditRows = db.audits.flatMap((a) => a.details);
  const signatureRows = db.audits.flatMap((a) => {
    const rows: DigitalSignatureRecord[] = [];
    if (a.signatures.auditor) rows.push(a.signatures.auditor);
    if (a.signatures.unitPic) rows.push(a.signatures.unitPic);
    return rows;
  });
  const followUpRows = db.audits.flatMap((a) => (a.followUp ? [a.followUp] : []));

  return {
    users: db.users.map(sanitizeUser),
    units: db.units,
    categories: db.categories,
    checklists: db.checklists,
    audits: dataAuditRows,
    details: detailAuditRows,
    signatures: signatureRows,
    followUps: followUpRows,
    logs: db.logs.slice(0, 250),
    settings: {
      hospitalName: db.settings.hospitalName,
      hospitalAddress: db.settings.hospitalAddress,
      appName: db.settings.appName,
      auditPeriodLabel: db.settings.auditPeriodLabel,
      auditPeriodStart: db.settings.auditPeriodStart,
      auditPeriodEnd: db.settings.auditPeriodEnd,
      complianceTarget: db.settings.complianceTarget,
      spreadsheetName: db.settings.spreadsheetName || '',
    },
  };
}

async function syncToGas(
  urlStr: string,
  action: 'test' | 'init' | 'push' | 'pull',
  actor: StoredUser,
  db: PersistedDatabase
) {
  const validated = validateAppsScriptUrl(urlStr);
  if (!validated.ok) {
    return { ok: false, error: validated.error };
  }

  const syncSecret = (process.env.GAS_SYNC_SECRET ?? '').trim();
  const payload = {
    action,
    secret: syncSecret || undefined,
    actor: {
      id: actor.id,
      username: actor.username,
      fullName: actor.fullName,
      role: actor.role,
    },
    data: action === 'push' ? buildGasPayload(db) : undefined,
  };

  try {
    const upstream = await fetch(validated.url.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: JSON.stringify(payload),
      redirect: 'follow',
    });
    const text = await upstream.text();
    try {
      const parsed = JSON.parse(text);
      return parsed;
    } catch {
      return {
        ok: false,
        error:
          'Respon Google Apps Script bukan JSON valid. Pastikan Web App di-deploy ulang dengan akses "Anyone" dan kode Code.gs terbaru.',
      };
    }
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Gagal menghubungi Google Apps Script.',
    };
  }
}

function isValidGasExecUrlServer(url: string): boolean {
  const trimmed = (url || '').trim();
  return trimmed.startsWith('https://script.google.com/macros/s/') && trimmed.endsWith('/exec');
}

async function triggerAutoSyncIfEnabled(db: PersistedDatabase, actor: StoredUser) {
  const targetUrl = (db.settings.gasWebAppUrl || '').trim();
  if (!db.settings.autoSyncGas || !isValidGasExecUrlServer(targetUrl)) return;
  const result = await syncToGas(targetUrl, 'push', actor, db);
  db.settings.lastGasSyncAt = new Date().toISOString();
  db.settings.lastGasSyncStatus = result?.ok ? 'success' : 'error';
  db.settings.lastGasSyncMessage = result?.ok
    ? 'Sinkronisasi otomatis ke Google Sheets berhasil.'
    : result?.error || 'Sinkronisasi otomatis gagal.';
  db.settings.updatedAt = Date.now();
  saveDatabase(db);
}

export function createApiApp(): Express {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '18mb' }));

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (req.headers.cookie && req.headers.cookie.includes(`${SETTINGS_COOKIE_NAME}=`)) {
      const db = loadDatabase();
      rehydrateSettingsFromCookie(req, db);
    }
    next();
  });

  app.get('/api/health', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({ ok: true, runtime: IS_VERCEL ? 'vercel' : 'node' });
  });

  // Public auth status check
  app.get('/api/auth/status', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const db = loadDatabase();
    const hasStaffPasswordAccounts = db.users.some(
      (u) => u.active && u.authProvider !== 'google' && u.authProvider !== 'pin'
    );
    res.json({
      ok: true,
      needsInitialSetup: false,
      googleAuthEnabled: true,
      pinAuthEnabled: true,
      hasStaffAccounts: hasStaffPasswordAccounts,
      hospitalName: db.settings.hospitalName,
      appName: db.settings.appName,
      logoDataUrl: db.settings.logoDataUrl,
    });
  });

  // Official Google OAuth server-side verification & whitelist check
  app.post('/api/auth/google', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const authHeader = req.headers.authorization || '';
    const headerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const accessToken =
      typeof req.body?.accessToken === 'string' && req.body.accessToken.trim()
        ? req.body.accessToken.trim()
        : headerToken;
    const idToken = typeof req.body?.idToken === 'string' ? req.body.idToken.trim() : '';

    if (!accessToken && !idToken) {
      return res.status(400).json({ ok: false, error: 'Token autentikasi Google tidak ditemukan.' });
    }

    const verified = await verifyGoogleTokensServerSide(accessToken, idToken);
    if (!verified.ok) {
      return res.status(401).json({ ok: false, error: verified.error });
    }

    const { email, name, picture } = verified.profile;
    const allowedEmails = getAllowedGoogleEmails();
    const db = loadDatabase();

    if (!allowedEmails.has(email)) {
      appendLog(
        db,
        { id: 'SYSTEM', username: email, role: 'viewer' },
        'LOGIN_GOOGLE_DENIED',
        'SESSION',
        email,
        `Akses Google ditolak untuk email tidak terdaftar: ${email}`
      );
      saveDatabase(db);
      clearSessionCookie(req, res);
      return res.status(403).json({
        ok: false,
        code: 'EMAIL_NOT_WHITELISTED',
        error: 'Akses ditolak. Akun Google Anda belum terdaftar.',
      });
    }

    const now = new Date().toISOString();
    let user = db.users.find((u) => u.email.trim().toLowerCase() === email);

    if (user) {
      if (!user.active) {
        clearSessionCookie(req, res);
        return res.status(403).json({
          ok: false,
          error: 'Akun Anda sedang dinonaktifkan. Hubungi Super Admin Komite PPI.',
        });
      }
      user.lastLoginAt = now;
      user.authProvider = 'google';
      if (picture) user.avatarUrl = picture;
      if (!user.fullName || user.fullName.toLowerCase() === user.username.toLowerCase()) {
        user.fullName = name;
      }
    } else {
      const baseUsername =
        email
          .split('@')[0]
          .toLowerCase()
          .replace(/[^a-z0-9._-]/g, '')
          .slice(0, 32) || 'google.user';
      let uniqueUsername = baseUsername;
      let suffix = 1;
      while (db.users.some((u) => u.username.toLowerCase() === uniqueUsername)) {
        uniqueUsername = `${baseUsername}${suffix}`;
        suffix += 1;
      }
      const { hash, salt } = hashPassword(crypto.randomBytes(32).toString('hex'));
      const stableHash = crypto.createHash('sha256').update(email).digest('hex').slice(0, 10).toUpperCase();
      user = {
        id: `USR-GGL-${stableHash}`,
        username: uniqueUsername,
        fullName: name,
        role: 'super_admin',
        unit: 'Komite PPI',
        email,
        active: true,
        createdAt: now,
        lastLoginAt: now,
        authProvider: 'google',
        avatarUrl: picture || undefined,
        passwordHash: hash,
        passwordSalt: salt,
      };
      db.users.push(user);
    }

    appendLog(db, user, 'LOGIN_GOOGLE', 'SESSION', user.id, `Login Google berhasil (${email}) sebagai ${user.role}`);
    saveDatabase(db);

    const { token, ttlMs } = createSessionToken(user, 'google', true);
    setSessionCookie(req, res, token, ttlMs);
    return res.json({
      ok: true,
      token,
      user: sanitizeUser(user),
    });
  });

  // Server-side 6-digit PIN login with brute-force rate limiting
  app.post('/api/auth/pin', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const rateKey = getRateLimitKey(req, 'pin');
    const currentLock = checkRateLimit(rateKey);
    if (currentLock.locked) {
      return res.status(429).json({
        ok: false,
        code: 'RATE_LIMITED',
        error: `Terlalu banyak percobaan gagal. Coba lagi dalam ${currentLock.retryAfterSeconds} detik.`,
        retryAfterSeconds: currentLock.retryAfterSeconds,
        lockedUntil: currentLock.lockedUntil,
      });
    }

    const pin = typeof req.body?.pin === 'string' ? req.body.pin.trim() : '';
    if (!/^\d{6}$/.test(pin)) {
      return res.status(400).json({
        ok: false,
        error: 'PIN harus terdiri dari tepat 6 digit angka.',
      });
    }

    const db = loadDatabase();
    if (!verifyAccessPin(pin)) {
      const failState = recordFailedLoginAttempt(rateKey, PIN_MAX_FAILURES);
      appendLog(
        db,
        { id: 'SYSTEM', username: 'pin-attempt', role: 'viewer' },
        'LOGIN_PIN_FAILED',
        'SESSION',
        rateKey,
        failState.locked
          ? `Percobaan PIN gagal berulang — dikunci sementara ${failState.retryAfterSeconds} detik`
          : `Percobaan PIN salah (sisa percobaan: ${failState.remainingAttempts})`
      );
      saveDatabase(db);

      if (failState.locked) {
        return res.status(429).json({
          ok: false,
          code: 'RATE_LIMITED',
          error: `PIN yang Anda masukkan salah. Terlalu banyak percobaan gagal, coba lagi dalam ${failState.retryAfterSeconds} detik.`,
          retryAfterSeconds: failState.retryAfterSeconds,
          lockedUntil: failState.lockedUntil,
          remainingAttempts: 0,
        });
      }

      return res.status(401).json({
        ok: false,
        code: 'INVALID_PIN',
        error: 'PIN yang Anda masukkan salah.',
        remainingAttempts: failState.remainingAttempts,
      });
    }

    clearRateLimit(rateKey);
    const now = new Date().toISOString();
    let pinUser = db.users.find((u) => u.id === 'USR-PIN-PPI');
    if (pinUser) {
      if (!pinUser.active) {
        return res.status(403).json({
          ok: false,
          error: 'Akses akun PIN sedang dinonaktifkan oleh administrator.',
        });
      }
      pinUser.lastLoginAt = now;
      pinUser.authProvider = 'pin';
    } else {
      const { hash, salt } = hashPassword(crypto.randomBytes(32).toString('hex'));
      pinUser = {
        id: 'USR-PIN-PPI',
        username: 'ipcn.pin',
        fullName: 'Tim Supervisi PPI',
        role: 'super_admin',
        unit: 'Komite PPI',
        email: 'ppi.kuningan@mayapadahospital.com',
        active: true,
        createdAt: now,
        lastLoginAt: now,
        authProvider: 'pin',
        passwordHash: hash,
        passwordSalt: salt,
      };
      db.users.push(pinUser);
    }

    appendLog(db, pinUser, 'LOGIN_PIN', 'SESSION', pinUser.id, `Login PIN berhasil sebagai ${pinUser.role}`);
    saveDatabase(db);

    const { token, ttlMs } = createSessionToken(pinUser, 'pin', true);
    setSessionCookie(req, res, token, ttlMs);
    return res.json({
      ok: true,
      token,
      user: sanitizeUser(pinUser),
    });
  });

  // One-time atomic first-run Super Admin bootstrap
  app.post('/api/auth/bootstrap-admin', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const db = loadDatabase();
    if (db.users.some((u) => isAdminRole(u.role))) {
      return res.status(409).json({
        ok: false,
        error: 'Akun Super Admin awal sudah dikonfigurasi. Silakan masuk menggunakan halaman login.',
      });
    }

    const username = sanitizeText(req.body?.username, 40).toLowerCase().replace(/[^a-z0-9._-]/g, '');
    const fullName = sanitizeText(req.body?.fullName, 100);
    const email = sanitizeText(req.body?.email, 120);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!username || username.length < 3) {
      return res.status(400).json({ ok: false, error: 'Username minimal 3 karakter (huruf/angka).' });
    }
    if (!fullName || fullName.length < 2) {
      return res.status(400).json({ ok: false, error: 'Nama lengkap wajib diisi.' });
    }
    if (password.length < 8) {
      return res.status(400).json({ ok: false, error: 'Password minimal 8 karakter demi keamanan.' });
    }

    const { hash, salt } = hashPassword(password);
    const now = new Date().toISOString();
    const adminUser: StoredUser = {
      id: `USR-${Date.now()}`,
      username,
      fullName,
      role: 'super_admin',
      unit: 'Komite PPI',
      email: email || `${username}@mayapadahospital.com`,
      active: true,
      createdAt: now,
      lastLoginAt: now,
      authProvider: 'password',
      passwordHash: hash,
      passwordSalt: salt,
    };

    db.users.push(adminUser);
    appendLog(db, adminUser, 'BOOTSTRAP_SUPER_ADMIN', 'USERS', adminUser.id, `Aktivasi Super Admin awal (${username})`);
    saveDatabase(db);

    const { token, ttlMs } = createSessionToken(adminUser, 'password', true);
    setSessionCookie(req, res, token, ttlMs);
    return res.status(201).json({
      ok: true,
      token,
      user: sanitizeUser(adminUser),
    });
  });

  // Staff username/password login endpoint (preserves multi-role RBAC staff accounts)
  app.post('/api/auth/login', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const rateKey = getRateLimitKey(req, 'password');
    const currentLock = checkRateLimit(rateKey);
    if (currentLock.locked) {
      return res.status(429).json({
        ok: false,
        error: `Terlalu banyak percobaan login gagal. Coba lagi dalam ${currentLock.retryAfterSeconds} detik.`,
        retryAfterSeconds: currentLock.retryAfterSeconds,
        lockedUntil: currentLock.lockedUntil,
      });
    }

    const username = sanitizeText(req.body?.username, 60).toLowerCase();
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const rememberMe = Boolean(req.body?.rememberMe);

    if (!username || !password) {
      return res.status(400).json({ ok: false, error: 'Username dan password wajib diisi.' });
    }

    const db = loadDatabase();
    const user = db.users.find((u) => u.username.toLowerCase() === username);

    if (!user || !verifyPassword(password, user.passwordHash, user.passwordSalt)) {
      recordFailedLoginAttempt(rateKey, 5);
      return res.status(401).json({ ok: false, error: 'Username atau password salah. Silakan periksa kembali.' });
    }

    if (!user.active) {
      return res.status(403).json({
        ok: false,
        error: 'Akun Anda sedang dinonaktifkan. Hubungi Admin / Super Admin PPI untuk aktivasi.',
      });
    }

    clearRateLimit(rateKey);
    user.lastLoginAt = new Date().toISOString();
    appendLog(db, user, 'LOGIN', 'SESSION', user.id, `Login berhasil sebagai ${user.role}`);
    saveDatabase(db);

    const { token, ttlMs } = createSessionToken(user, 'password', rememberMe);
    setSessionCookie(req, res, token, ttlMs);
    return res.json({
      ok: true,
      token,
      user: sanitizeUser(user),
    });
  });

  app.post('/api/auth/logout', (req: AuthedRequest, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const { token, viaCookie } = extractRequestToken(req);
    if (viaCookie && !isSameOriginMutationAllowed(req)) {
      return res.status(403).json({ ok: false, error: 'Permintaan lintas origin tidak diizinkan.' });
    }
    if (token) {
      const user = verifySessionToken(token);
      revokeSessionToken(token);
      if (user) {
        const db = loadDatabase();
        appendLog(db, user, 'LOGOUT', 'SESSION', user.id, 'Logout dari aplikasi');
        saveDatabase(db);
      }
    }
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({ ok: true, user: sanitizeUser(req.authUser!), token: req.authToken });
  });

  // Self-service change own username and/or password (requires current password)
  app.post('/api/auth/change-credentials', requireAuth, async (req: AuthedRequest, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const db = loadDatabase();
    const actor = db.users.find((u) => u.id === req.authUser!.id);
    if (!actor) return res.status(404).json({ ok: false, error: 'Akun tidak ditemukan.' });

    const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
    if (!currentPassword || !verifyPassword(currentPassword, actor.passwordHash, actor.passwordSalt)) {
      return res.status(401).json({ ok: false, error: 'Password saat ini tidak sesuai.' });
    }

    const rawUsername = sanitizeText(req.body?.newUsername, 40).toLowerCase().replace(/[^a-z0-9._-]/g, '');
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

    if (!rawUsername && !newPassword) {
      return res.status(400).json({ ok: false, error: 'Isi username baru atau password baru untuk memperbarui akun.' });
    }

    const changes: string[] = [];
    if (rawUsername && rawUsername !== actor.username.toLowerCase()) {
      if (rawUsername.length < 3) {
        return res.status(400).json({ ok: false, error: 'Username baru minimal 3 karakter (huruf/angka/._-).' });
      }
      if (db.users.some((u) => u.id !== actor.id && u.username.toLowerCase() === rawUsername)) {
        return res.status(409).json({ ok: false, error: 'Username baru sudah digunakan oleh akun lain.' });
      }
      actor.username = rawUsername;
      changes.push(`username -> ${rawUsername}`);
    }

    if (newPassword) {
      if (newPassword.length < 6) {
        return res.status(400).json({ ok: false, error: 'Password baru minimal 6 karakter.' });
      }
      const { hash, salt } = hashPassword(newPassword);
      actor.passwordHash = hash;
      actor.passwordSalt = salt;
      changes.push('password diperbarui');
    }

    appendLog(db, actor, 'CHANGE_CREDENTIALS', 'USERS', actor.id, changes.join(', ') || 'Perbarui kredensial');
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);

    return res.json({ ok: true, user: sanitizeUser(actor) });
  });

  // Get full application state (filtered by role)
  app.get('/api/state', requireAuth, (req: AuthedRequest, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const db = loadDatabase();
    res.json({
      ok: true,
      data: buildPublicState(db, req.authUser!),
      nextAuditNumber: generateAuditNumber(db, new Date().toISOString().slice(0, 10)),
    });
  });

  app.get('/api/audits/next-number', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const dateParam = sanitizeText(req.query.date, 20) || new Date().toISOString().slice(0, 10);
    res.json({ ok: true, auditNumber: generateAuditNumber(db, dateParam) });
  });

  // Create audit (Super Admin, Admin/IPCN, Auditor)
  app.post('/api/audits', requireAuth, requireRole(AUDITOR_AND_UP), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const body = req.body ?? {};

    const auditDate = sanitizeText(body.auditDate, 20);
    const auditTime = sanitizeText(body.auditTime, 10) || new Date().toTimeString().slice(0, 5);
    const shiftRaw = sanitizeText(body.shift, 15);
    const shift: AuditShift = (['Pagi', 'Siang', 'Malam'] as AuditShift[]).includes(shiftRaw as AuditShift)
      ? (shiftRaw as AuditShift)
      : 'Pagi';
    const unitId = sanitizeText(body.unitId, 50);
    const categoryId = sanitizeText(body.categoryId, 50);
    const status: AuditStatus = body.status === 'Draft' ? 'Draft' : 'Terkirim';
    const notes = sanitizeText(body.notes, 1500);
    const findingsSummary = sanitizeText(body.findingsSummary, 2500);
    const recommendation = sanitizeText(body.recommendation, 2500);
    const photoDataUrl = validateImageDataUrl(body.photoDataUrl, 5 * 1024 * 1024);
    const photoCaption = sanitizeText(body.photoCaption, 200);
    const repairNotes = sanitizeText(body.repairNotes, 2000);
    const repairPhotoDataUrl = validateImageDataUrl(body.repairPhotoDataUrl, 5 * 1024 * 1024);
    const repairPhotoCaption = sanitizeText(body.repairPhotoCaption, 200);

    if (!auditDate || !/^\d{4}-\d{2}-\d{2}$/.test(auditDate)) {
      return res.status(400).json({ ok: false, error: 'Tanggal audit tidak valid (format YYYY-MM-DD).' });
    }
    const unit = db.units.find((u) => u.id === unitId);
    if (!unit) {
      return res.status(400).json({ ok: false, error: 'Unit yang diaudit wajib dipilih.' });
    }
    const category = db.categories.find((c) => c.id === categoryId);
    if (!category) {
      return res.status(400).json({ ok: false, error: 'Kategori audit wajib dipilih.' });
    }

    const auditedStaffName = sanitizeText(body.auditedStaffName, 120) || unit.picName || 'Penanggung Jawab Unit';

    const rawDetails = Array.isArray(body.details) ? body.details : [];
    const auditId = `AUD-${Date.now()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
    const requestedAuditNumber = sanitizeText(body.auditNumber, 40);
    const auditNumber =
      requestedAuditNumber && !db.audits.some((a) => a.auditNumber === requestedAuditNumber)
        ? requestedAuditNumber
        : generateAuditNumber(db, auditDate);

    // Duplicate guard within 45s
    const duplicate = db.audits.find(
      (a) =>
        a.auditDate === auditDate &&
        a.unitId === unitId &&
        a.categoryId === categoryId &&
        a.auditorId === actor.id &&
        a.auditedStaffName.toLowerCase() === auditedStaffName.toLowerCase() &&
        Date.now() - new Date(a.createdAt).getTime() < 45_000
    );
    if (duplicate) {
      return res.status(409).json({
        ok: false,
        error: `Data audit serupa baru saja tersimpan (${duplicate.auditNumber}). Duplikasi dicegah.`,
      });
    }

    const details: AuditDetailItem[] = rawDetails.map((item: Record<string, unknown>, idx: number) => ({
      id: `DTL-${auditId}-${idx + 1}`,
      auditId,
      checklistId: sanitizeText(item.checklistId, 60) || `ITEM-${idx + 1}`,
      categoryId,
      question: sanitizeText(item.question, 500),
      answer: normalizeAnswer(typeof item.answer === 'string' ? item.answer : ''),
      note: sanitizeText(item.note, 400),
      finding: sanitizeText(item.finding, 500) || undefined,
      recommendation: sanitizeText(item.recommendation, 500) || undefined,
      photoDataUrl: validateImageDataUrl(item.photoDataUrl, 3 * 1024 * 1024) || undefined,
    }));

    if (status === 'Terkirim' && details.length > 0) {
      const unanswered = details.filter((d) => !d.answer).length;
      if (unanswered > 0) {
        return res.status(400).json({
          ok: false,
          error: `Masih terdapat ${unanswered} item checklist yang belum dinilai. Lengkapi seluruh penilaian atau simpan sebagai Draft.`,
        });
      }
    }

    const metrics = computeComplianceMetrics(details, findingsSummary);

    const auditorSigPng = validateImageDataUrl(body.signatures?.auditor?.signaturePng, 2 * 1024 * 1024);
    const unitPicSigPng = validateImageDataUrl(body.signatures?.unitPic?.signaturePng, 2 * 1024 * 1024);

    if (status === 'Terkirim' && (!auditorSigPng || !unitPicSigPng)) {
      return res.status(400).json({
        ok: false,
        error: 'Untuk mengirim audit final, tanda tangan Auditor/IPCN dan Penanggung Jawab Unit wajib dibubuhkan.',
      });
    }

    const now = new Date().toISOString();
    const signatures: AuditRecord['signatures'] = {};
    if (auditorSigPng) {
      signatures.auditor = {
        id: `SIG-AUD-${auditId}`,
        auditId,
        signerType: 'auditor',
        signerName: sanitizeText(body.signatures?.auditor?.signerName, 120) || actor.fullName,
        signerTitle: sanitizeText(body.signatures?.auditor?.signerTitle, 100) || 'IPCN / Auditor PPI',
        unitName: sanitizeText(body.signatures?.auditor?.unitName, 100) || actor.unit || 'Komite PPI',
        signedAt: sanitizeText(body.signatures?.auditor?.signedAt, 40) || now,
        signaturePng: auditorSigPng,
      };
    }
    if (unitPicSigPng) {
      signatures.unitPic = {
        id: `SIG-PIC-${auditId}`,
        auditId,
        signerType: 'unit_pic',
        signerName: sanitizeText(body.signatures?.unitPic?.signerName, 120) || auditedStaffName,
        signerTitle: sanitizeText(body.signatures?.unitPic?.signerTitle, 100) || 'Penanggung Jawab Unit',
        unitName: sanitizeText(body.signatures?.unitPic?.unitName, 100) || unit.name,
        signedAt: sanitizeText(body.signatures?.unitPic?.signedAt, 40) || now,
        signaturePng: unitPicSigPng,
      };
    }

    const hasIssues = metrics.totalFindings > 0 || metrics.totalNeedsImprovement > 0;
    const followUpStatus: FollowUpStatus = hasIssues ? 'Belum Ditindaklanjuti' : 'Selesai';

    const newAudit: AuditRecord = {
      id: auditId,
      auditNumber,
      auditDate,
      auditTime,
      shift,
      auditorId: actor.id,
      auditorName: sanitizeText(body.auditorName, 120) || actor.fullName,
      unitId: unit.id,
      unitName: unit.name,
      auditedStaffName,
      categoryId: category.id,
      categoryName: category.name,
      status,
      notes: notes || undefined,
      findingsSummary,
      recommendation,
      photoDataUrl: photoDataUrl || undefined,
      photoCaption: photoCaption || undefined,
      repairNotes: repairNotes || undefined,
      repairPhotoDataUrl: repairPhotoDataUrl || undefined,
      repairPhotoCaption: repairPhotoCaption || undefined,
      totalApplicable: metrics.totalApplicable,
      totalCompliant: metrics.totalCompliant,
      totalFindings: metrics.totalFindings,
      totalNeedsImprovement: metrics.totalNeedsImprovement,
      complianceRate: metrics.complianceRate,
      followUpStatus,
      createdAt: now,
      updatedAt: now,
      details,
      signatures,
      followUp: {
        id: `FU-${auditId}`,
        auditId,
        status: followUpStatus,
        actionTaken: hasIssues ? '' : 'Seluruh item patuh — tidak memerlukan tindak lanjut.',
        picName: auditedStaffName,
        targetDate: '',
        completedDate: hasIssues ? '' : auditDate,
        updatedBy: actor.fullName,
        updatedAt: now,
        history: [
          {
            timestamp: now,
            actorName: actor.fullName,
            status: followUpStatus,
            note: hasIssues
              ? `Audit dicatat dengan ${metrics.totalFindings} tidak patuh & ${metrics.totalNeedsImprovement} perlu perbaikan.`
              : 'Audit selesai tanpa temuan.',
          },
        ],
      },
    };

    db.audits.unshift(newAudit);
    appendLog(
      db,
      actor,
      status === 'Draft' ? 'CREATE_AUDIT_DRAFT' : 'SUBMIT_AUDIT',
      'AUDIT_HEADER',
      newAudit.id,
      `${newAudit.auditNumber} — ${unit.name} (${category.name}), Kepatuhan ${metrics.complianceRate}%`
    );
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);

    return res.status(201).json({ ok: true, audit: newAudit });
  });

  // Update audit (Super Admin & Admin can edit any; Auditor can edit own audits)
  app.put('/api/audits/:id', requireAuth, requireRole(AUDITOR_AND_UP), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const idx = db.audits.findIndex((a) => a.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ ok: false, error: 'Data audit tidak ditemukan.' });
    }
    const existing = db.audits[idx];
    if (actor.role === 'auditor' && existing.auditorId !== actor.id) {
      return res.status(403).json({
        ok: false,
        error: 'Auditor hanya dapat mengubah data audit miliknya sendiri.',
      });
    }

    const body = req.body ?? {};
    const unitId = sanitizeText(body.unitId, 50) || existing.unitId;
    const categoryId = sanitizeText(body.categoryId, 50) || existing.categoryId;
    const unit = db.units.find((u) => u.id === unitId) ?? { id: existing.unitId, name: existing.unitName };
    const category = db.categories.find((c) => c.id === categoryId) ?? {
      id: existing.categoryId,
      name: existing.categoryName,
    };
    const status: AuditStatus = body.status === 'Draft' ? 'Draft' : 'Terkirim';
    const auditedStaffName = sanitizeText(body.auditedStaffName, 120) || existing.auditedStaffName;
    const auditDate = sanitizeText(body.auditDate, 20) || existing.auditDate;
    const auditTime = sanitizeText(body.auditTime, 10) || existing.auditTime || '';
    const shiftRaw = sanitizeText(body.shift, 15);
    const shift: AuditShift | undefined = (['Pagi', 'Siang', 'Malam'] as AuditShift[]).includes(shiftRaw as AuditShift)
      ? (shiftRaw as AuditShift)
      : existing.shift;

    const details: AuditDetailItem[] =
      Array.isArray(body.details) && body.details.length > 0
        ? body.details.map((item: Record<string, unknown>, i: number) => ({
            id: sanitizeText(item.id, 80) || `DTL-${existing.id}-${i + 1}`,
            auditId: existing.id,
            checklistId: sanitizeText(item.checklistId, 60) || `ITEM-${i + 1}`,
            categoryId: category.id,
            question: sanitizeText(item.question, 500),
            answer: normalizeAnswer(typeof item.answer === 'string' ? item.answer : ''),
            note: sanitizeText(item.note, 400),
            finding: sanitizeText(item.finding, 500) || undefined,
            recommendation: sanitizeText(item.recommendation, 500) || undefined,
            photoDataUrl: validateImageDataUrl(item.photoDataUrl, 3 * 1024 * 1024) || undefined,
          }))
        : existing.details;

    if (status === 'Terkirim' && details.length > 0) {
      const unanswered = details.filter((d) => !d.answer).length;
      if (unanswered > 0) {
        return res.status(400).json({
          ok: false,
          error: `Masih ada ${unanswered} item checklist yang belum dinilai.`,
        });
      }
    }

    const nextFindingsSummary =
      body.findingsSummary !== undefined ? sanitizeText(body.findingsSummary, 2500) : existing.findingsSummary;
    const metrics = computeComplianceMetrics(details, nextFindingsSummary);

    const auditorSigPng =
      validateImageDataUrl(body.signatures?.auditor?.signaturePng, 2 * 1024 * 1024) ||
      existing.signatures.auditor?.signaturePng ||
      '';
    const unitPicSigPng =
      validateImageDataUrl(body.signatures?.unitPic?.signaturePng, 2 * 1024 * 1024) ||
      existing.signatures.unitPic?.signaturePng ||
      '';

    if (status === 'Terkirim' && (!auditorSigPng || !unitPicSigPng)) {
      return res.status(400).json({
        ok: false,
        error: 'Tanda tangan Auditor dan Penanggung Jawab Unit wajib lengkap untuk status Terkirim.',
      });
    }

    const now = new Date().toISOString();
    const hasIssues = metrics.totalFindings > 0 || metrics.totalNeedsImprovement > 0;
    const updated: AuditRecord = {
      ...existing,
      auditDate,
      auditTime,
      shift,
      unitId: unit.id,
      unitName: unit.name,
      auditedStaffName,
      categoryId: category.id,
      categoryName: category.name,
      status,
      notes: body.notes !== undefined ? sanitizeText(body.notes, 1500) : existing.notes,
      findingsSummary: nextFindingsSummary,
      recommendation:
        body.recommendation !== undefined ? sanitizeText(body.recommendation, 2500) : existing.recommendation,
      photoDataUrl:
        body.photoDataUrl === null
          ? undefined
          : validateImageDataUrl(body.photoDataUrl, 5 * 1024 * 1024) || existing.photoDataUrl,
      photoCaption: body.photoCaption !== undefined ? sanitizeText(body.photoCaption, 200) : existing.photoCaption,
      repairNotes: body.repairNotes !== undefined ? sanitizeText(body.repairNotes, 2000) : existing.repairNotes,
      repairPhotoDataUrl:
        body.repairPhotoDataUrl === null
          ? undefined
          : validateImageDataUrl(body.repairPhotoDataUrl, 5 * 1024 * 1024) || existing.repairPhotoDataUrl,
      repairPhotoCaption:
        body.repairPhotoCaption !== undefined ? sanitizeText(body.repairPhotoCaption, 200) : existing.repairPhotoCaption,
      totalApplicable: metrics.totalApplicable,
      totalCompliant: metrics.totalCompliant,
      totalFindings: metrics.totalFindings,
      totalNeedsImprovement: metrics.totalNeedsImprovement,
      complianceRate: metrics.complianceRate,
      followUpStatus: !hasIssues
        ? 'Selesai'
        : existing.followUpStatus === 'Selesai'
        ? 'Belum Ditindaklanjuti'
        : existing.followUpStatus,
      updatedAt: now,
      details,
      signatures: {
        auditor: auditorSigPng
          ? {
              id: existing.signatures.auditor?.id || `SIG-AUD-${existing.id}`,
              auditId: existing.id,
              signerType: 'auditor',
              signerName:
                sanitizeText(body.signatures?.auditor?.signerName, 120) ||
                existing.signatures.auditor?.signerName ||
                existing.auditorName,
              signerTitle:
                sanitizeText(body.signatures?.auditor?.signerTitle, 100) ||
                existing.signatures.auditor?.signerTitle ||
                'IPCN / Auditor PPI',
              unitName:
                sanitizeText(body.signatures?.auditor?.unitName, 100) ||
                existing.signatures.auditor?.unitName ||
                'Komite PPI',
              signedAt:
                sanitizeText(body.signatures?.auditor?.signedAt, 40) ||
                existing.signatures.auditor?.signedAt ||
                now,
              signaturePng: auditorSigPng,
            }
          : undefined,
        unitPic: unitPicSigPng
          ? {
              id: existing.signatures.unitPic?.id || `SIG-PIC-${existing.id}`,
              auditId: existing.id,
              signerType: 'unit_pic',
              signerName:
                sanitizeText(body.signatures?.unitPic?.signerName, 120) ||
                existing.signatures.unitPic?.signerName ||
                auditedStaffName,
              signerTitle:
                sanitizeText(body.signatures?.unitPic?.signerTitle, 100) ||
                existing.signatures.unitPic?.signerTitle ||
                'Penanggung Jawab Unit',
              unitName:
                sanitizeText(body.signatures?.unitPic?.unitName, 100) ||
                existing.signatures.unitPic?.unitName ||
                unit.name,
              signedAt:
                sanitizeText(body.signatures?.unitPic?.signedAt, 40) ||
                existing.signatures.unitPic?.signedAt ||
                now,
              signaturePng: unitPicSigPng,
            }
          : undefined,
      },
    };

    db.audits[idx] = updated;
    appendLog(db, actor, 'UPDATE_AUDIT', 'AUDIT_HEADER', updated.id, `Perbarui audit ${updated.auditNumber}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);

    res.json({ ok: true, audit: updated });
  });

  // Update follow-up status (Super Admin, Admin/IPCN, Auditor)
  app.patch('/api/audits/:id/followup', requireAuth, requireRole(AUDITOR_AND_UP), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const audit = db.audits.find((a) => a.id === req.params.id);
    if (!audit) {
      return res.status(404).json({ ok: false, error: 'Data audit tidak ditemukan.' });
    }

    const validStatuses = new Set<FollowUpStatus>([
      'Belum Ditindaklanjuti',
      'Dalam Proses',
      'Menunggu Verifikasi',
      'Selesai',
    ]);
    let status: FollowUpStatus = validStatuses.has(req.body?.status)
      ? (req.body.status as FollowUpStatus)
      : audit.followUpStatus;

    if (status === 'Selesai' && !isAdminRole(actor.role)) {
      status = 'Menunggu Verifikasi';
    }

    const now = new Date().toISOString();
    const evidencePhoto =
      req.body?.evidencePhotoDataUrl === null
        ? undefined
        : validateImageDataUrl(req.body?.evidencePhotoDataUrl, 5 * 1024 * 1024) ||
          audit.followUp?.evidencePhotoDataUrl;

    const actionTaken = sanitizeText(req.body?.actionTaken, 2000);
    const picName = sanitizeText(req.body?.picName, 120) || audit.followUp?.picName || audit.auditedStaffName;
    const targetDate = sanitizeText(req.body?.targetDate, 20) || audit.followUp?.targetDate || '';
    const history = Array.isArray(audit.followUp?.history) ? [...audit.followUp!.history!] : [];
    history.unshift({
      timestamp: now,
      actorName: actor.fullName,
      status,
      note: actionTaken || `Status diperbarui menjadi ${status}`,
    });

    audit.followUpStatus = status;
    audit.updatedAt = now;
    if (evidencePhoto) {
      audit.repairPhotoDataUrl = evidencePhoto;
    }
    if (actionTaken) {
      audit.repairNotes = actionTaken;
    }

    audit.followUp = {
      id: audit.followUp?.id || `FU-${audit.id}`,
      auditId: audit.id,
      status,
      actionTaken,
      picName,
      targetDate,
      completedDate: status === 'Selesai' ? sanitizeText(req.body?.completedDate, 20) || now.slice(0, 10) : '',
      evidencePhotoDataUrl: evidencePhoto,
      verifiedBy: status === 'Selesai' && isAdminRole(actor.role) ? actor.fullName : audit.followUp?.verifiedBy,
      verifiedAt: status === 'Selesai' && isAdminRole(actor.role) ? now : audit.followUp?.verifiedAt,
      verificationNotes: sanitizeText(req.body?.verificationNotes, 800) || audit.followUp?.verificationNotes,
      updatedBy: actor.fullName,
      updatedAt: now,
      history: history.slice(0, 30),
    };

    appendLog(db, actor, 'UPDATE_FOLLOWUP', 'FOLLOW_UP', audit.id, `${audit.auditNumber} -> ${status}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);

    res.json({ ok: true, audit });
  });

  // IPCN / Admin Verification endpoint
  app.patch('/api/audits/:id/verify-followup', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const audit = db.audits.find((a) => a.id === req.params.id);
    if (!audit) {
      return res.status(404).json({ ok: false, error: 'Data audit tidak ditemukan.' });
    }

    const approved = req.body?.approved !== false;
    const verificationNotes = sanitizeText(req.body?.verificationNotes, 1000);
    const now = new Date().toISOString();
    const nextStatus: FollowUpStatus = approved ? 'Selesai' : 'Dalam Proses';

    const history = Array.isArray(audit.followUp?.history) ? [...audit.followUp!.history!] : [];
    history.unshift({
      timestamp: now,
      actorName: actor.fullName,
      status: nextStatus,
      note: approved
        ? `Verifikasi IPCN disetujui. ${verificationNotes}`.trim()
        : `Verifikasi IPCN dikembalikan untuk perbaikan ulang. ${verificationNotes}`.trim(),
    });

    audit.followUpStatus = nextStatus;
    audit.updatedAt = now;
    audit.followUp = {
      id: audit.followUp?.id || `FU-${audit.id}`,
      auditId: audit.id,
      status: nextStatus,
      actionTaken: audit.followUp?.actionTaken || audit.repairNotes || '',
      picName: audit.followUp?.picName || audit.auditedStaffName,
      targetDate: audit.followUp?.targetDate || '',
      completedDate: approved ? now.slice(0, 10) : '',
      evidencePhotoDataUrl: audit.followUp?.evidencePhotoDataUrl || audit.repairPhotoDataUrl,
      verifiedBy: actor.fullName,
      verifiedAt: now,
      verificationNotes,
      updatedBy: actor.fullName,
      updatedAt: now,
      history: history.slice(0, 30),
    };

    appendLog(
      db,
      actor,
      approved ? 'VERIFY_FOLLOWUP_APPROVED' : 'VERIFY_FOLLOWUP_REJECTED',
      'FOLLOW_UP',
      audit.id,
      `${audit.auditNumber} — ${approved ? 'Terverifikasi Selesai' : 'Dikembalikan ke Dalam Proses'}`
    );
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);

    res.json({ ok: true, audit });
  });

  // Delete audit
  app.delete('/api/audits/:id', requireAuth, requireRole(AUDITOR_AND_UP), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const idx = db.audits.findIndex((a) => a.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ ok: false, error: 'Data audit tidak ditemukan.' });
    }
    const target = db.audits[idx];
    if (actor.role === 'auditor' && (target.auditorId !== actor.id || target.status !== 'Draft')) {
      return res.status(403).json({
        ok: false,
        error: 'Hanya Admin / Super Admin yang dapat menghapus audit terkirim. Auditor hanya dapat menghapus draft miliknya.',
      });
    }

    db.audits.splice(idx, 1);
    appendLog(db, actor, 'DELETE_AUDIT', 'AUDIT_HEADER', target.id, `Hapus audit ${target.auditNumber}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);

    res.json({ ok: true });
  });

  // ==========================
  // ADMIN PANEL: USERS CRUD
  // ==========================
  app.post('/api/users', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const username = sanitizeText(req.body?.username, 40).toLowerCase().replace(/[^a-z0-9._-]/g, '');
    const fullName = sanitizeText(req.body?.fullName, 100);
    const requestedRole: UserRole = VALID_ROLES.includes(req.body?.role) ? req.body.role : 'viewer';
    const unit = sanitizeText(req.body?.unit, 80) || 'Komite PPI';
    const email = sanitizeText(req.body?.email, 120);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (requestedRole === 'super_admin' && actor.role !== 'super_admin') {
      return res.status(403).json({ ok: false, error: 'Hanya Super Admin yang dapat membuat akun Super Admin.' });
    }
    if (!username || username.length < 3) {
      return res.status(400).json({ ok: false, error: 'Username minimal 3 karakter.' });
    }
    if (!fullName) {
      return res.status(400).json({ ok: false, error: 'Nama lengkap wajib diisi.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ ok: false, error: 'Password minimal 6 karakter.' });
    }
    if (db.users.some((u) => u.username.toLowerCase() === username)) {
      return res.status(409).json({ ok: false, error: 'Username sudah terdaftar.' });
    }

    const { hash, salt } = hashPassword(password);
    const newUser: StoredUser = {
      id: `USR-${Date.now()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      username,
      fullName,
      role: requestedRole,
      unit,
      email,
      active: req.body?.active !== false,
      createdAt: new Date().toISOString(),
      authProvider: 'password',
      passwordHash: hash,
      passwordSalt: salt,
    };

    db.users.push(newUser);
    appendLog(db, actor, 'CREATE_USER', 'USERS', newUser.id, `Tambah pengguna ${username} (${requestedRole})`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);

    res.status(201).json({ ok: true, user: sanitizeUser(newUser) });
  });

  app.put('/api/users/:id', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const user = db.users.find((u) => u.id === req.params.id);
    if (!user) return res.status(404).json({ ok: false, error: 'Pengguna tidak ditemukan.' });

    const newRole: UserRole = VALID_ROLES.includes(req.body?.role) ? req.body.role : user.role;
    const newActive = typeof req.body?.active === 'boolean' ? req.body.active : user.active;

    if ((user.role === 'super_admin' || newRole === 'super_admin') && actor.role !== 'super_admin') {
      return res.status(403).json({ ok: false, error: 'Hanya Super Admin yang dapat mengubah akun Super Admin.' });
    }

    const otherActiveAdmins = db.users.filter((u) => u.id !== user.id && isAdminRole(u.role) && u.active);
    if (isAdminRole(user.role) && (!isAdminRole(newRole) || !newActive) && otherActiveAdmins.length === 0) {
      return res.status(400).json({ ok: false, error: 'Minimal satu akun Admin / Super Admin aktif harus dipertahankan.' });
    }

    const rawNewUsername =
      typeof req.body?.username === 'string'
        ? sanitizeText(req.body.username, 40).toLowerCase().replace(/[^a-z0-9._-]/g, '')
        : '';
    if (rawNewUsername && rawNewUsername !== user.username.toLowerCase()) {
      if (rawNewUsername.length < 3) {
        return res.status(400).json({ ok: false, error: 'Username minimal 3 karakter.' });
      }
      if (db.users.some((u) => u.id !== user.id && u.username.toLowerCase() === rawNewUsername)) {
        return res.status(409).json({ ok: false, error: 'Username sudah terdaftar pada akun lain.' });
      }
      user.username = rawNewUsername;
    }

    user.fullName = sanitizeText(req.body?.fullName, 100) || user.fullName;
    user.unit = sanitizeText(req.body?.unit, 80) || user.unit;
    user.email = sanitizeText(req.body?.email, 120);
    user.role = newRole;
    user.active = newActive;

    appendLog(db, actor, 'UPDATE_USER', 'USERS', user.id, `Perbarui akun ${user.username} (${user.role}, aktif: ${user.active})`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);

    res.json({ ok: true, user: sanitizeUser(user) });
  });

  app.post('/api/users/:id/reset-password', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const user = db.users.find((u) => u.id === req.params.id);
    if (!user) return res.status(404).json({ ok: false, error: 'Pengguna tidak ditemukan.' });

    if (user.role === 'super_admin' && actor.role !== 'super_admin') {
      return res.status(403).json({ ok: false, error: 'Hanya Super Admin yang dapat mereset kredensial Super Admin.' });
    }

    const newUsername =
      typeof req.body?.newUsername === 'string'
        ? sanitizeText(req.body.newUsername, 40).toLowerCase().replace(/[^a-z0-9._-]/g, '')
        : '';
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

    if (!newUsername && !newPassword) {
      return res.status(400).json({ ok: false, error: 'Isi username baru atau password baru.' });
    }

    const changes: string[] = [];
    if (newUsername && newUsername !== user.username.toLowerCase()) {
      if (newUsername.length < 3) {
        return res.status(400).json({ ok: false, error: 'Username baru minimal 3 karakter.' });
      }
      if (db.users.some((u) => u.id !== user.id && u.username.toLowerCase() === newUsername)) {
        return res.status(409).json({ ok: false, error: 'Username baru sudah digunakan oleh akun lain.' });
      }
      user.username = newUsername;
      changes.push(`username -> ${newUsername}`);
    }

    if (newPassword) {
      if (newPassword.length < 6) {
        return res.status(400).json({ ok: false, error: 'Password baru minimal 6 karakter.' });
      }
      const { hash, salt } = hashPassword(newPassword);
      user.passwordHash = hash;
      user.passwordSalt = salt;
      changes.push('password direset');
    }

    revokeSessionsByUserId(user.id, req.authToken);

    appendLog(db, actor, 'RESET_CREDENTIALS', 'USERS', user.id, `Reset kredensial ${user.username}: ${changes.join(', ')}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);
    res.json({ ok: true, user: sanitizeUser(user) });
  });

  app.delete('/api/users/:id', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const idx = db.users.findIndex((u) => u.id === req.params.id);
    if (idx === -1) return res.status(404).json({ ok: false, error: 'Pengguna tidak ditemukan.' });
    const target = db.users[idx];

    if (target.id === actor.id) {
      return res.status(400).json({ ok: false, error: 'Anda tidak dapat menghapus akun yang sedang digunakan.' });
    }
    if (target.role === 'super_admin' && actor.role !== 'super_admin') {
      return res.status(403).json({ ok: false, error: 'Hanya Super Admin yang dapat menghapus akun Super Admin.' });
    }
    if (isAdminRole(target.role) && db.users.filter((u) => isAdminRole(u.role) && u.active).length <= 1) {
      return res.status(400).json({ ok: false, error: 'Minimal satu akun Admin / Super Admin aktif harus dipertahankan.' });
    }

    db.users.splice(idx, 1);
    revokeSessionsByUserId(target.id);
    appendLog(db, actor, 'DELETE_USER', 'USERS', target.id, `Hapus akun ${target.username}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);

    res.json({ ok: true });
  });

  // ==========================
  // MASTER UNITS CRUD
  // ==========================
  app.post('/api/master/units', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const name = sanitizeText(req.body?.name, 80);
    const code = sanitizeText(req.body?.code, 20).toUpperCase() || name.slice(0, 6).toUpperCase().replace(/\s+/g, '');
    if (!name) return res.status(400).json({ ok: false, error: 'Nama unit wajib diisi.' });
    if (db.units.some((u) => u.name.toLowerCase() === name.toLowerCase())) {
      return res.status(409).json({ ok: false, error: 'Nama unit sudah ada.' });
    }

    const unit: MasterUnit = {
      id: `UNIT-${Date.now().toString().slice(-6)}`,
      code,
      name,
      unitType: sanitizeText(req.body?.unitType, 60) || 'Rawat Inap',
      floorOrArea: sanitizeText(req.body?.floorOrArea, 100),
      picName: sanitizeText(req.body?.picName, 100),
      active: req.body?.active !== false,
    };
    db.units.push(unit);
    appendLog(db, actor, 'CREATE_UNIT', 'UNITS', unit.id, `Tambah unit ${unit.name}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);
    res.status(201).json({ ok: true, unit });
  });

  app.put('/api/master/units/:id', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const unit = db.units.find((u) => u.id === req.params.id);
    if (!unit) return res.status(404).json({ ok: false, error: 'Unit tidak ditemukan.' });

    unit.code = sanitizeText(req.body?.code, 20).toUpperCase() || unit.code;
    unit.name = sanitizeText(req.body?.name, 80) || unit.name;
    unit.unitType = sanitizeText(req.body?.unitType, 60) || unit.unitType || 'Layanan Klinis';
    unit.floorOrArea = sanitizeText(req.body?.floorOrArea, 100);
    unit.picName = sanitizeText(req.body?.picName, 100);
    if (typeof req.body?.active === 'boolean') unit.active = req.body.active;

    appendLog(db, actor, 'UPDATE_UNIT', 'UNITS', unit.id, `Perbarui unit ${unit.name}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);
    res.json({ ok: true, unit });
  });

  app.delete('/api/master/units/:id', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const idx = db.units.findIndex((u) => u.id === req.params.id);
    if (idx === -1) return res.status(404).json({ ok: false, error: 'Unit tidak ditemukan.' });
    const [removed] = db.units.splice(idx, 1);
    appendLog(db, actor, 'DELETE_UNIT', 'UNITS', removed.id, `Hapus unit ${removed.name}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);
    res.json({ ok: true });
  });

  // ==========================
  // MASTER CATEGORIES CRUD
  // ==========================
  app.post('/api/master/categories', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const name = sanitizeText(req.body?.name, 80);
    const code = sanitizeText(req.body?.code, 20).toUpperCase() || name.slice(0, 8).toUpperCase().replace(/\s+/g, '');
    if (!name) return res.status(400).json({ ok: false, error: 'Nama kategori audit wajib diisi.' });
    if (db.categories.some((c) => c.name.toLowerCase() === name.toLowerCase())) {
      return res.status(409).json({ ok: false, error: 'Kategori audit sudah ada.' });
    }

    const category: MasterCategory = {
      id: `CAT-${Date.now().toString().slice(-6)}`,
      code,
      name,
      description: sanitizeText(req.body?.description, 300),
      active: req.body?.active !== false,
    };
    db.categories.push(category);
    appendLog(db, actor, 'CREATE_CATEGORY', 'CATEGORIES', category.id, `Tambah kategori ${category.name}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);
    res.status(201).json({ ok: true, category });
  });

  app.put('/api/master/categories/:id', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const category = db.categories.find((c) => c.id === req.params.id);
    if (!category) return res.status(404).json({ ok: false, error: 'Kategori tidak ditemukan.' });

    category.code = sanitizeText(req.body?.code, 20).toUpperCase() || category.code;
    category.name = sanitizeText(req.body?.name, 80) || category.name;
    category.description = sanitizeText(req.body?.description, 300);
    if (typeof req.body?.active === 'boolean') category.active = req.body.active;

    appendLog(db, actor, 'UPDATE_CATEGORY', 'CATEGORIES', category.id, `Perbarui kategori ${category.name}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);
    res.json({ ok: true, category });
  });

  app.delete('/api/master/categories/:id', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const idx = db.categories.findIndex((c) => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ ok: false, error: 'Kategori tidak ditemukan.' });
    const [removed] = db.categories.splice(idx, 1);
    appendLog(db, actor, 'DELETE_CATEGORY', 'CATEGORIES', removed.id, `Hapus kategori ${removed.name}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);
    res.json({ ok: true });
  });

  // ==========================
  // MASTER CHECKLIST CRUD
  // ==========================
  app.post('/api/master/checklists', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const categoryId = sanitizeText(req.body?.categoryId, 50);
    const question = sanitizeText(req.body?.question, 500);
    if (!db.categories.some((c) => c.id === categoryId)) {
      return res.status(400).json({ ok: false, error: 'Kategori pertanyaan wajib dipilih.' });
    }
    if (!question) {
      return res.status(400).json({ ok: false, error: 'Pertanyaan checklist wajib diisi.' });
    }

    const existingInCat = db.checklists.filter((c) => c.categoryId === categoryId);
    const item: MasterChecklistItem = {
      id: `CHK-${Date.now().toString().slice(-6)}`,
      categoryId,
      code: sanitizeText(req.body?.code, 20).toUpperCase() || `Q-${existingInCat.length + 1}`,
      question,
      standardRef: sanitizeText(req.body?.standardRef, 120) || 'Standar PPI RS',
      active: req.body?.active !== false,
      order: Number(req.body?.order) || existingInCat.length + 1,
    };
    db.checklists.push(item);
    appendLog(db, actor, 'CREATE_CHECKLIST', 'CHECKLIST', item.id, `Tambah pertanyaan ${item.code}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);
    res.status(201).json({ ok: true, checklist: item });
  });

  app.put('/api/master/checklists/:id', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const item = db.checklists.find((c) => c.id === req.params.id);
    if (!item) return res.status(404).json({ ok: false, error: 'Checklist tidak ditemukan.' });

    if (req.body?.categoryId && db.categories.some((c) => c.id === req.body.categoryId)) {
      item.categoryId = req.body.categoryId;
    }
    item.code = sanitizeText(req.body?.code, 20).toUpperCase() || item.code;
    item.question = sanitizeText(req.body?.question, 500) || item.question;
    item.standardRef = sanitizeText(req.body?.standardRef, 120);
    if (typeof req.body?.active === 'boolean') item.active = req.body.active;
    if (Number.isFinite(Number(req.body?.order))) item.order = Number(req.body.order);

    appendLog(db, actor, 'UPDATE_CHECKLIST', 'CHECKLIST', item.id, `Perbarui pertanyaan ${item.code}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);
    res.json({ ok: true, checklist: item });
  });

  app.delete('/api/master/checklists/:id', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const idx = db.checklists.findIndex((c) => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ ok: false, error: 'Checklist tidak ditemukan.' });
    const [removed] = db.checklists.splice(idx, 1);
    appendLog(db, actor, 'DELETE_CHECKLIST', 'CHECKLIST', removed.id, `Hapus pertanyaan ${removed.code}`);
    saveDatabase(db);
    await triggerAutoSyncIfEnabled(db, actor);
    res.json({ ok: true });
  });

  // ==========================
  // APP SETTINGS
  // ==========================
  app.put('/api/settings', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    const db = loadDatabase();
    const actor = req.authUser!;
    const body = req.body ?? {};

    let nextGasUrl = db.settings.gasWebAppUrl;
    if (body.gasWebAppUrl !== undefined) {
      const gasCheck = normalizeSafeHttpUrl(String(body.gasWebAppUrl ?? ''), 2000);
      if (!gasCheck.ok) {
        return res.status(400).json({ ok: false, error: gasCheck.error });
      }
      nextGasUrl = gasCheck.value;
    }

    let nextSpreadsheetUrl = db.settings.spreadsheetUrl || '';
    if (body.spreadsheetUrl !== undefined) {
      const sheetCheck = normalizeSafeHttpUrl(String(body.spreadsheetUrl ?? ''), 2000);
      if (!sheetCheck.ok) {
        return res.status(400).json({ ok: false, error: sheetCheck.error });
      }
      nextSpreadsheetUrl = sheetCheck.value;
    }

    const gasUrlChanged = body.gasWebAppUrl !== undefined && nextGasUrl !== (db.settings.gasWebAppUrl || '');
    const requestedAutoSync =
      body.autoSyncGas !== undefined ? Boolean(body.autoSyncGas) : db.settings.autoSyncGas;
    const nextAutoSyncGas = requestedAutoSync && isValidGasExecUrlServer(nextGasUrl);

    db.settings = {
      ...db.settings,
      hospitalName: sanitizeText(body.hospitalName, 140) || db.settings.hospitalName,
      hospitalAddress: sanitizeText(body.hospitalAddress, 240) || db.settings.hospitalAddress,
      appName: sanitizeText(body.appName, 120) || db.settings.appName,
      logoDataUrl:
        body.logoDataUrl === ''
          ? ''
          : validateImageDataUrl(body.logoDataUrl, 2 * 1024 * 1024) || db.settings.logoDataUrl,
      auditPeriodLabel: sanitizeText(body.auditPeriodLabel, 80) || db.settings.auditPeriodLabel,
      auditPeriodStart: sanitizeText(body.auditPeriodStart, 20) || db.settings.auditPeriodStart,
      auditPeriodEnd: sanitizeText(body.auditPeriodEnd, 20) || db.settings.auditPeriodEnd,
      complianceTarget: Number.isFinite(Number(body.complianceTarget))
        ? Math.min(100, Math.max(50, Number(body.complianceTarget)))
        : db.settings.complianceTarget,
      gasWebAppUrl: nextGasUrl,
      spreadsheetName:
        body.spreadsheetName !== undefined
          ? sanitizeText(body.spreadsheetName, 120)
          : db.settings.spreadsheetName,
      spreadsheetUrl: nextSpreadsheetUrl,
      autoSyncGas: nextAutoSyncGas,
      ...(gasUrlChanged
        ? {
            lastGasSyncStatus: 'idle' as const,
            lastGasSyncMessage: '',
          }
        : {}),
      updatedAt: Date.now(),
    };

    appendLog(db, actor, 'UPDATE_SETTINGS', 'SETTINGS', 'SETTINGS', 'Perbarui identitas RS dan pengaturan sistem');
    saveDatabase(db);
    setSettingsCookie(req, res, db.settings);
    res.json({ ok: true, settings: db.settings });
  });

  // ==========================
  // GOOGLE SHEETS SYNC PROXY
  // ==========================
  app.post('/api/gas/sync', requireAuth, requireRole(ADMIN_ROLES), async (req: AuthedRequest, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const db = loadDatabase();
    const actor = req.authUser!;
    const action = req.body?.action;
    if (!['test', 'init', 'push', 'pull'].includes(action)) {
      return res.status(400).json({ ok: false, error: 'Aksi sinkronisasi tidak valid.' });
    }

    const urlToUse =
      sanitizeText(req.body?.webAppUrl, 2000) ||
      db.settings.gasWebAppUrl ||
      (process.env.GAS_WEB_APP_URL ?? '').trim();
    if (!urlToUse) {
      return res.status(400).json({ ok: false, error: 'URL Web App Google Apps Script belum diisi.' });
    }

    if (req.body?.spreadsheetName !== undefined) {
      const incomingName = sanitizeText(req.body.spreadsheetName, 120);
      if (incomingName) db.settings.spreadsheetName = incomingName;
    }
    if (req.body?.spreadsheetUrl !== undefined) {
      const incomingSheet = normalizeSafeHttpUrl(String(req.body.spreadsheetUrl ?? ''), 2000);
      if (incomingSheet.ok && incomingSheet.value) {
        db.settings.spreadsheetUrl = incomingSheet.value;
      }
    }
    if (req.body?.autoSyncGas !== undefined) {
      db.settings.autoSyncGas = Boolean(req.body.autoSyncGas);
    }

    const result = await syncToGas(urlToUse, action, actor, db);
    const now = new Date().toISOString();

    if (result?.ok) {
      const normalizedGas = normalizeSafeHttpUrl(urlToUse, 2000);
      db.settings.gasWebAppUrl = normalizedGas.ok ? normalizedGas.value : urlToUse;
      db.settings.lastGasSyncAt = now;
      db.settings.lastGasSyncStatus = 'success';
      if (typeof result.spreadsheetName === 'string' && result.spreadsheetName.trim()) {
        db.settings.spreadsheetName = sanitizeText(result.spreadsheetName, 120);
      }
      if (typeof result.spreadsheetUrl === 'string' && result.spreadsheetUrl.trim()) {
        const validSheetUrl = validateSpreadsheetUrl(result.spreadsheetUrl);
        if (validSheetUrl) db.settings.spreadsheetUrl = validSheetUrl;
      }
      const syncMsg = String(result.message || `Aksi ${action} berhasil.`);
      db.settings.lastGasSyncMessage = syncMsg;
      db.settings.updatedAt = Date.now();

      if (action === 'pull' && result.data) {
        if (Array.isArray(result.data.units) && result.data.units.length > 0) db.units = result.data.units;
        if (Array.isArray(result.data.categories) && result.data.categories.length > 0)
          db.categories = result.data.categories;
        if (Array.isArray(result.data.checklists) && result.data.checklists.length > 0)
          db.checklists = result.data.checklists;
        if (Array.isArray(result.data.audits)) db.audits = result.data.audits;
      }

      appendLog(db, actor, `GAS_${String(action).toUpperCase()}`, 'GOOGLE_SHEETS', 'SYNC', syncMsg);
      saveDatabase(db);
      setSettingsCookie(req, res, db.settings);
      return res.json({
        ok: true,
        message: db.settings.lastGasSyncMessage,
        result,
        state: buildPublicState(db, actor),
      });
    }

    db.settings.lastGasSyncAt = now;
    db.settings.lastGasSyncStatus = 'error';
    db.settings.lastGasSyncMessage = result?.error || 'Sinkronisasi gagal.';
    db.settings.updatedAt = Date.now();
    saveDatabase(db);
    setSettingsCookie(req, res, db.settings);
    return res.status(502).json({ ok: false, error: db.settings.lastGasSyncMessage });
  });

  // Expose modular Google Apps Script source files for Admin viewing & ZIP download
  app.get('/api/gas/files', requireAuth, requireRole(ADMIN_ROLES), (_req: AuthedRequest, res) => {
    const candidateDirs = [
      path.resolve(PROJECT_ROOT, 'google-apps-script'),
      path.resolve(process.cwd(), 'google-apps-script'),
    ];
    const gasDir = candidateDirs.find((d) => fs.existsSync(d)) || candidateDirs[0];
    const expectedFiles = ['Code.gs', 'Index.html', 'Style.html', 'JavaScript.html'];
    const files = expectedFiles.map((fileName) => {
      const fullPath = path.resolve(gasDir, fileName);
      if (!fullPath.startsWith(gasDir + path.sep) || !fs.existsSync(fullPath)) {
        return { name: fileName, content: '' };
      }
      return {
        name: fileName,
        content: fs.readFileSync(fullPath, 'utf-8'),
      };
    });
    res.json({ ok: true, files });
  });

  // Clean JSON 404 for unknown /api/* paths
  app.use('/api', (_req, res) => {
    res.status(404).json({ ok: false, error: 'Endpoint API tidak ditemukan.' });
  });

  return app;
}
