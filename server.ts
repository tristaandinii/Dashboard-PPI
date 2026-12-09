import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  appendLog,
  generateAuditNumber,
  hashPassword,
  loadDatabase,
  sanitizeUser,
  saveDatabase,
  verifyPassword,
  type PersistedDatabase,
  type StoredUser,
} from './server/store.ts';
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
} from './src/types/ppi.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const isProduction = process.env.NODE_ENV === 'production';

function resolvePort(): number {
  const portIdx = process.argv.indexOf('--port');
  if (portIdx !== -1 && process.argv[portIdx + 1]) {
    const cliPort = Number(process.argv[portIdx + 1]);
    if (Number.isFinite(cliPort) && cliPort > 0) return cliPort;
  }
  if (!isProduction) {
    const envPort = Number(process.env.PORT);
    if (Number.isFinite(envPort) && envPort > 0 && envPort !== 8080) return envPort;
    return 3000;
  }
  return Number(process.env.PORT || 3000);
}

function resolveHost(): string {
  const hostIdx = process.argv.indexOf('--host');
  if (hostIdx !== -1 && process.argv[hostIdx + 1]) return process.argv[hostIdx + 1];
  return '0.0.0.0';
}

const PORT = resolvePort();
const HOST = resolveHost();

// Session signing key (env or cryptographically random in-memory secret)
const SESSION_SECRET = (process.env.SESSION_SECRET || '').trim() || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_STANDARD_MS = 1000 * 60 * 60 * 12; // 12 hours
const SESSION_TTL_REMEMBER_MS = 1000 * 60 * 60 * 24 * 7; // 7 days

interface ActiveSession {
  token: string;
  userId: string;
  expiresAt: number;
}

const activeSessions = new Map<string, ActiveSession>();

function createSessionToken(userId: string, rememberMe = false): string {
  const nonce = crypto.randomBytes(24).toString('hex');
  const issuedAt = Date.now();
  const payload = `${userId}.${issuedAt}.${nonce}`;
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('hex');
  const token = `${payload}.${sig}`;
  activeSessions.set(token, {
    token,
    userId,
    expiresAt: issuedAt + (rememberMe ? SESSION_TTL_REMEMBER_MS : SESSION_TTL_STANDARD_MS),
  });
  return token;
}

function verifySessionToken(token: string): StoredUser | null {
  const session = activeSessions.get(token);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    activeSessions.delete(token);
    return null;
  }
  const parts = token.split('.');
  if (parts.length !== 4) return null;
  const [userId, issuedAt, nonce, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`${userId}.${issuedAt}.${nonce}`)
    .digest('hex');
  try {
    if (!crypto.timingSafeEqual(Buffer.from(sig, 'hex'), Buffer.from(expectedSig, 'hex'))) {
      return null;
    }
  } catch {
    return null;
  }
  const db = loadDatabase();
  const user = db.users.find((u) => u.id === session.userId && u.active);
  return user ?? null;
}

interface AuthedRequest extends Request {
  authUser?: StoredUser;
  authToken?: string;
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) {
    return res.status(401).json({ ok: false, error: 'Sesi tidak ditemukan. Silakan login kembali.' });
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

const ADMIN_ROLES: UserRole[] = ['super_admin', 'admin'];
const AUDITOR_AND_UP: UserRole[] = ['super_admin', 'admin', 'auditor'];
const VALID_ROLES: UserRole[] = ['super_admin', 'admin', 'auditor', 'viewer'];

const ALLOWED_GAS_HOSTS = new Set(['script.google.com', 'script.googleusercontent.com']);
const ALLOWED_SHEET_HOSTS = new Set(['docs.google.com']);

function validateAppsScriptUrl(rawUrl: string): { ok: true; url: URL } | { ok: false; error: string } {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:') {
      return { ok: false, error: 'URL Google Apps Script wajib menggunakan protokol HTTPS.' };
    }
    if (!ALLOWED_GAS_HOSTS.has(parsed.hostname)) {
      return {
        ok: false,
        error: 'Host URL tidak diizinkan. Gunakan URL resmi https://script.google.com/macros/s/.../exec.',
      };
    }
    return { ok: true, url: parsed };
  } catch {
    return { ok: false, error: 'Format URL Google Apps Script tidak valid.' };
  }
}

function validateSpreadsheetUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' && ALLOWED_SHEET_HOSTS.has(parsed.hostname)) {
      return parsed.toString();
    }
  } catch {
    // ignore invalid
  }
  return '';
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
      headers: { 'Content-Type': 'application/json' },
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

async function triggerAutoSyncIfEnabled(db: PersistedDatabase, actor: StoredUser) {
  if (!db.settings.autoSyncGas || !db.settings.gasWebAppUrl) return;
  const result = await syncToGas(db.settings.gasWebAppUrl, 'push', actor, db);
  db.settings.lastGasSyncAt = new Date().toISOString();
  db.settings.lastGasSyncStatus = result?.ok ? 'success' : 'error';
  db.settings.lastGasSyncMessage = result?.ok
    ? 'Sinkronisasi otomatis ke Google Sheets berhasil.'
    : result?.error || 'Sinkronisasi otomatis gagal.';
  saveDatabase(db);
}

async function createServer() {
  const app = express();
  app.use(express.json({ limit: '18mb' }));

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  // Public auth status check (tells client whether first-run Super Admin setup is needed)
  app.get('/api/auth/status', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const db = loadDatabase();
    const hasAdmin = db.users.some((u) => isAdminRole(u.role) && u.active);
    res.json({
      ok: true,
      needsInitialSetup: !hasAdmin,
      hospitalName: db.settings.hospitalName,
      appName: db.settings.appName,
      logoDataUrl: db.settings.logoDataUrl,
    });
  });

  // One-time atomic first-run Super Admin bootstrap (locks itself immediately once any admin exists)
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
      passwordHash: hash,
      passwordSalt: salt,
    };

    db.users.push(adminUser);
    appendLog(db, adminUser, 'BOOTSTRAP_SUPER_ADMIN', 'USERS', adminUser.id, `Aktivasi Super Admin awal (${username})`);
    saveDatabase(db);

    const token = createSessionToken(adminUser.id, true);
    return res.status(201).json({
      ok: true,
      token,
      user: sanitizeUser(adminUser),
    });
  });

  // Login endpoint
  app.post('/api/auth/login', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const username = sanitizeText(req.body?.username, 60).toLowerCase();
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const rememberMe = Boolean(req.body?.rememberMe);

    if (!username || !password) {
      return res.status(400).json({ ok: false, error: 'Username dan password wajib diisi.' });
    }

    const db = loadDatabase();
    const user = db.users.find((u) => u.username.toLowerCase() === username);

    if (!user || !verifyPassword(password, user.passwordHash, user.passwordSalt)) {
      return res.status(401).json({ ok: false, error: 'Username atau password salah. Silakan periksa kembali.' });
    }

    if (!user.active) {
      return res.status(403).json({
        ok: false,
        error: 'Akun Anda sedang dinonaktifkan. Hubungi Admin / Super Admin PPI untuk aktivasi.',
      });
    }

    user.lastLoginAt = new Date().toISOString();
    appendLog(db, user, 'LOGIN', 'SESSION', user.id, `Login berhasil sebagai ${user.role}`);
    saveDatabase(db);

    const token = createSessionToken(user.id, rememberMe);
    return res.json({
      ok: true,
      token,
      user: sanitizeUser(user),
    });
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthedRequest, res) => {
    res.setHeader('Cache-Control', 'no-store');
    if (req.authToken) {
      activeSessions.delete(req.authToken);
    }
    if (req.authUser) {
      const db = loadDatabase();
      appendLog(db, req.authUser, 'LOGOUT', 'SESSION', req.authUser.id, 'Logout dari aplikasi');
      saveDatabase(db);
    }
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({ ok: true, user: sanitizeUser(req.authUser!) });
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

    // Only Admin / Super Admin (IPCN) can mark Selesai directly; Auditor moves to Menunggu Verifikasi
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

  // Delete audit (Super Admin & Admin can delete any; Auditor can delete own Draft only)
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

    for (const [tok, sess] of activeSessions.entries()) {
      if (sess.userId === user.id && tok !== req.authToken) {
        activeSessions.delete(tok);
      }
    }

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
    for (const [tok, sess] of activeSessions.entries()) {
      if (sess.userId === target.id) activeSessions.delete(tok);
    }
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

    const nextGasUrl = sanitizeText(body.gasWebAppUrl, 400);
    if (nextGasUrl) {
      const check = validateAppsScriptUrl(nextGasUrl);
      if (!check.ok) {
        return res.status(400).json({ ok: false, error: check.error });
      }
    }

    const nextSpreadsheetUrl =
      body.spreadsheetUrl !== undefined ? validateSpreadsheetUrl(String(body.spreadsheetUrl || '')) : db.settings.spreadsheetUrl;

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
      spreadsheetName: sanitizeText(body.spreadsheetName, 100) || db.settings.spreadsheetName,
      spreadsheetUrl: nextSpreadsheetUrl,
      autoSyncGas: Boolean(body.autoSyncGas),
    };

    appendLog(db, actor, 'UPDATE_SETTINGS', 'SETTINGS', 'SETTINGS', 'Perbarui identitas RS dan pengaturan sistem');
    saveDatabase(db);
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
      sanitizeText(req.body?.webAppUrl, 400) ||
      db.settings.gasWebAppUrl ||
      (process.env.GAS_WEB_APP_URL ?? '').trim();
    if (!urlToUse) {
      return res.status(400).json({ ok: false, error: 'URL Web App Google Apps Script belum diisi.' });
    }

    const result = await syncToGas(urlToUse, action, actor, db);
    const now = new Date().toISOString();

    if (result?.ok) {
      db.settings.gasWebAppUrl = urlToUse;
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
    saveDatabase(db);
    return res.status(502).json({ ok: false, error: db.settings.lastGasSyncMessage });
  });

  // Expose modular Google Apps Script source files for Admin viewing & ZIP download
  app.get('/api/gas/files', requireAuth, requireRole(ADMIN_ROLES), (_req: AuthedRequest, res) => {
    const gasDir = path.resolve(__dirname, 'google-apps-script');
    const expectedFiles = [
      'Code.gs',
      'Index.html',
      'Style.html',
      'JavaScript.html',
    ];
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

  let viteServer: { close: () => Promise<void> } | null = null;
  if (!isProduction) {
    const disableHmr = process.env.DISABLE_HMR === 'true';
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: !disableHmr,
        ws: disableHmr ? false : undefined,
        watch: disableHmr ? null : {},
      },
      appType: 'spa',
    });
    viteServer = vite;
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distPath, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  const httpServer = app.listen(PORT, HOST, () => {
    console.log(`Mayapada Hospital Kuningan PPI Audit server listening on http://${HOST}:${PORT}`);
  });

  const shutdown = () => {
    httpServer.close(() => {
      if (viteServer) {
        viteServer.close().finally(() => process.exit(0));
      } else {
        process.exit(0);
      }
    });
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}

createServer().catch((err) => {
  console.error('Failed to start PPI Audit server:', err);
  process.exit(1);
});
