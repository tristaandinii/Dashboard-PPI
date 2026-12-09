import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  normalizeAnswer,
  type ActivityLogRecord,
  type AppSettings,
  type AuditRecord,
  type MasterCategory,
  type MasterChecklistItem,
  type MasterUnit,
  type UserAccount,
  type UserRole,
} from '../src/types/ppi.ts';

export interface StoredUser extends UserAccount {
  passwordHash: string;
  passwordSalt: string;
}

export interface ServerAuthConfig {
  pinHash: string;
  pinSalt: string;
}

export interface PersistedDatabase {
  users: StoredUser[];
  units: MasterUnit[];
  categories: MasterCategory[];
  checklists: MasterChecklistItem[];
  audits: AuditRecord[];
  logs: ActivityLogRecord[];
  settings: AppSettings;
  authConfig?: ServerAuthConfig;
}

export interface PersistedSessionRecord {
  tokenHash: string;
  userId: string;
  authMethod: 'google' | 'pin' | 'password';
  expiresAt: number;
}

const IS_VERCEL = Boolean(process.env.VERCEL);
const BUNDLED_DATA_DIR = path.resolve(process.cwd(), '.ppi-data');
const DATA_DIR = IS_VERCEL ? path.join(os.tmpdir(), 'mhk-ppi-data') : BUNDLED_DATA_DIR;
const DB_FILE = path.join(DATA_DIR, 'ppi-database.json');
const SEED_DB_FILE = path.join(BUNDLED_DATA_DIR, 'ppi-database.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'ppi-sessions.json');
const REVOKED_SESSIONS_FILE = path.join(DATA_DIR, 'ppi-revoked-sessions.json');

// Pre-computed scrypt hash + salt for default server-side 6-digit access PIN (overridable via PPI_LOGIN_PIN env var)
const DEFAULT_PIN_SALT = 'ca7b071c08447c108a7a8dba42c2af94';
const DEFAULT_PIN_HASH =
  '3d1fb51e33e3a907da10250720657e979f8ef2cd141bb84dac5998734565f084c758e2dc1890904b152b728586c7f410a7a4bd33a31e8b0c50e68256addc19ce';

export const DEFAULT_ALLOWED_GOOGLE_EMAILS = [
  'tristaandinii@gmail.com',
  'jimmyjuan0305@gmail.com',
];

export function getAllowedGoogleEmails(): Set<string> {
  const envList = (process.env.ALLOWED_GOOGLE_EMAILS ?? '')
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
  const source = envList.length > 0 ? envList : DEFAULT_ALLOWED_GOOGLE_EMAILS;
  return new Set(source.map((e) => e.trim().toLowerCase()));
}

export function hashPassword(password: string, salt?: string): { hash: string; salt: string } {
  const actualSalt = salt ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, actualSalt, 64).toString('hex');
  return { hash: derived, salt: actualSalt };
}

export function verifyPassword(password: string, hash: string, salt: string): boolean {
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(hash, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function sanitizeUser(u: StoredUser): UserAccount {
  return {
    id: u.id,
    username: u.username,
    fullName: u.fullName,
    role: u.role,
    unit: u.unit,
    email: u.email,
    active: u.active,
    createdAt: u.createdAt,
    lastLoginAt: u.lastLoginAt,
    authProvider: u.authProvider,
    avatarUrl: u.avatarUrl,
  };
}

function inferUnitType(name: string): string {
  const upper = name.toUpperCase();
  if (upper.includes('IGD')) return 'Gawat Darurat';
  if (upper.startsWith('IPD')) return 'Rawat Inap';
  if (upper.startsWith('OPD') || upper === 'MCU') return 'Rawat Jalan';
  if (upper.includes('ICU') || upper.includes('ICCU')) return 'Perawatan Intensif';
  if (upper === 'OT' || upper === 'CATHLAB' || upper.includes('LDR') || upper.includes('ASEPTIK')) return 'Tindakan & Bedah';
  if (upper.includes('LAB') || upper.includes('RAD') || upper.includes('FARMASI')) return 'Penunjang Medis';
  return 'Layanan Khusus';
}

export function createInitialMasterUnits(): MasterUnit[] {
  return [
    { id: 'UNIT-001', code: 'IGD', name: 'IGD', unitType: 'Gawat Darurat', floorOrArea: 'Lantai 1', picName: '', active: true },
    { id: 'UNIT-002', code: 'IPD5', name: 'IPD 5', unitType: 'Rawat Inap', floorOrArea: 'Lantai 5', picName: '', active: true },
    { id: 'UNIT-003', code: 'IPD7', name: 'IPD 7', unitType: 'Rawat Inap', floorOrArea: 'Lantai 7', picName: '', active: true },
    { id: 'UNIT-004', code: 'IPD8', name: 'IPD 8', unitType: 'Rawat Inap', floorOrArea: 'Lantai 8', picName: '', active: true },
    { id: 'UNIT-005', code: 'OPD1', name: 'OPD 1', unitType: 'Rawat Jalan', floorOrArea: 'Lantai 1', picName: '', active: true },
    { id: 'UNIT-006', code: 'OPD2', name: 'OPD 2', unitType: 'Rawat Jalan', floorOrArea: 'Lantai 2', picName: '', active: true },
    { id: 'UNIT-007', code: 'OPD3', name: 'OPD 3', unitType: 'Rawat Jalan', floorOrArea: 'Lantai 3', picName: '', active: true },
    { id: 'UNIT-008', code: 'OPD9', name: 'OPD 9', unitType: 'Rawat Jalan', floorOrArea: 'Lantai 9', picName: '', active: true },
    { id: 'UNIT-009', code: 'ICUNICUPICU', name: 'ICU/NICU/PICU', unitType: 'Perawatan Intensif', floorOrArea: 'Lantai 3', picName: '', active: true },
    { id: 'UNIT-010', code: 'ICCU', name: 'ICCU', unitType: 'Perawatan Intensif', floorOrArea: 'Lantai 3', picName: '', active: true },
    { id: 'UNIT-011', code: 'OT', name: 'OT', unitType: 'Tindakan & Bedah', floorOrArea: 'Lantai 3', picName: '', active: true },
    { id: 'UNIT-012', code: 'LAB', name: 'LABORATORIUM', unitType: 'Penunjang Medis', floorOrArea: 'Lantai 2', picName: '', active: true },
    { id: 'UNIT-013', code: 'RAD', name: 'RADIOLOGI', unitType: 'Penunjang Medis', floorOrArea: 'Lantai 1', picName: '', active: true },
    { id: 'UNIT-014', code: 'FARM3', name: 'FARMASI LANTAI 3', unitType: 'Penunjang Medis', floorOrArea: 'Lantai 3', picName: '', active: true },
    { id: 'UNIT-015', code: 'KEMO', name: 'KEMOTERAPI', unitType: 'Layanan Khusus', floorOrArea: 'Lantai 6', picName: '', active: true },
    { id: 'UNIT-016', code: 'HD', name: 'HEMODIALISA', unitType: 'Layanan Khusus', floorOrArea: 'Lantai 4', picName: '', active: true },
    { id: 'UNIT-017', code: 'CATH', name: 'CATHLAB', unitType: 'Tindakan & Bedah', floorOrArea: 'Lantai 3', picName: '', active: true },
    { id: 'UNIT-018', code: 'LDR', name: 'LDR/BABY ROOM', unitType: 'Tindakan & Bedah', floorOrArea: 'Lantai 5', picName: '', active: true },
    { id: 'UNIT-019', code: 'ASEPTIK', name: 'ASEPTIK ROOM', unitType: 'Tindakan & Bedah', floorOrArea: 'Lantai 3', picName: '', active: true },
    { id: 'UNIT-020', code: 'MCU', name: 'MCU', unitType: 'Rawat Jalan', floorOrArea: 'Lantai 2', picName: '', active: true },
    { id: 'UNIT-021', code: 'MMCK', name: 'MMCK', unitType: 'Layanan Khusus', floorOrArea: 'Area Layanan', picName: '', active: true },
  ];
}

export function createInitialCategories(): MasterCategory[] {
  return [
    {
      id: 'CAT-HH',
      code: 'HH',
      name: 'Hand Hygiene',
      description: 'Kepatuhan kebersihan tangan petugas sesuai 5 Momen dan 6 Langkah WHO.',
      active: true,
    },
    {
      id: 'CAT-APD',
      code: 'APD',
      name: 'APD (Alat Pelindung Diri)',
      description: 'Kepatuhan pemakaian dan pelepasan Alat Pelindung Diri sesuai indikasi transmisi.',
      active: true,
    },
    {
      id: 'CAT-5R',
      code: '5R',
      name: '5R',
      description: 'Penerapan budaya Ringkas, Rapi, Resik, Rawat, dan Rajin di seluruh area unit.',
      active: true,
    },
    {
      id: 'CAT-LNG',
      code: 'LINGKUNGAN',
      name: 'Lingkungan',
      description: 'Kebersihan permukaan, pengelolaan limbah infeksius/non-infeksius, benda tajam, dan isolasi.',
      active: true,
    },
    {
      id: 'CAT-SARPRAS',
      code: 'SARPRAS',
      name: 'Sarana dan Prasarana PPI',
      description: 'Ketersediaan handrub, wastafel, sabun, tisu, tempat sampah medis, dan poster edukasi PPI.',
      active: true,
    },
  ];
}

export function createInitialChecklists(): MasterChecklistItem[] {
  return [
    // 1. Hand Hygiene
    { id: 'CHK-HH-01', categoryId: 'CAT-HH', code: 'HH-01', question: 'Kebersihan tangan sebelum kontak pasien.', standardRef: 'WHO 5 Moments — Momen 1', active: true, order: 1 },
    { id: 'CHK-HH-02', categoryId: 'CAT-HH', code: 'HH-02', question: 'Kebersihan tangan sebelum tindakan aseptik.', standardRef: 'WHO 5 Moments — Momen 2', active: true, order: 2 },
    { id: 'CHK-HH-03', categoryId: 'CAT-HH', code: 'HH-03', question: 'Kebersihan tangan setelah terkena cairan tubuh pasien.', standardRef: 'WHO 5 Moments — Momen 3', active: true, order: 3 },
    { id: 'CHK-HH-04', categoryId: 'CAT-HH', code: 'HH-04', question: 'Kebersihan tangan setelah kontak pasien.', standardRef: 'WHO 5 Moments — Momen 4', active: true, order: 4 },
    { id: 'CHK-HH-05', categoryId: 'CAT-HH', code: 'HH-05', question: 'Kebersihan tangan setelah kontak lingkungan sekitar pasien.', standardRef: 'WHO 5 Moments — Momen 5', active: true, order: 5 },

    // 2. APD (Alat Pelindung Diri)
    { id: 'CHK-APD-01', categoryId: 'CAT-APD', code: 'APD-01', question: 'Penggunaan masker bedah / N95 sesuai indikasi paparan dan transmisi.', standardRef: 'Kewaspadaan Standar PPI', active: true, order: 1 },
    { id: 'CHK-APD-02', categoryId: 'CAT-APD', code: 'APD-02', question: 'Penggunaan sarung tangan sesuai indikasi dan diganti antar pasien.', standardRef: 'Kewaspadaan Standar PPI', active: true, order: 2 },
    { id: 'CHK-APD-03', categoryId: 'CAT-APD', code: 'APD-03', question: 'Penggunaan apron / gown pelindung sesuai indikasi risiko percikan.', standardRef: 'SOP APD Mayapada Hospital', active: true, order: 3 },
    { id: 'CHK-APD-04', categoryId: 'CAT-APD', code: 'APD-04', question: 'Penggunaan pelindung mata / face shield saat prosedur berisiko aerosol/percikan.', standardRef: 'Kewaspadaan Standar PPI', active: true, order: 4 },
    { id: 'CHK-APD-05', categoryId: 'CAT-APD', code: 'APD-05', question: 'Kepatuhan pelepasan APD secara berurutan dan diikuti kebersihan tangan.', standardRef: 'SOP Pemakaian & Pelepasan APD', active: true, order: 5 },

    // 3. 5R
    { id: 'CHK-5R-01', categoryId: 'CAT-5R', code: '5R-01', question: 'Ringkas — barang tidak terpakai dan kedaluwarsa telah disingkirkan dari area kerja.', standardRef: 'Standar 5R Rumah Sakit', active: true, order: 1 },
    { id: 'CHK-5R-02', categoryId: 'CAT-5R', code: '5R-02', question: 'Rapi — penyimpanan alat medis, BMHP, dan dokumen tertata dengan label jelas.', standardRef: 'Standar 5R Rumah Sakit', active: true, order: 2 },
    { id: 'CHK-5R-03', categoryId: 'CAT-5R', code: '5R-03', question: 'Resik — kebersihan meja kerja, troli tindakan, dan lemari penyimpanan terjaga.', standardRef: 'Standar 5R Rumah Sakit', active: true, order: 3 },
    { id: 'CHK-5R-04', categoryId: 'CAT-5R', code: '5R-04', question: 'Rawat — standar kebersihan, jarak penyimpanan dari lantai, dan jadwal pemeliharaan terpelihara.', standardRef: 'PMK 27/2017 — PPI', active: true, order: 4 },
    { id: 'CHK-5R-05', categoryId: 'CAT-5R', code: '5R-05', question: 'Rajin — konsistensi penerapan 5R dan audit mandiri unit berjalan rutin.', standardRef: 'Standar Akreditasi PPI', active: true, order: 5 },

    // 4. Lingkungan
    { id: 'CHK-LNG-01', categoryId: 'CAT-LNG', code: 'LNG-01', question: 'Kebersihan lantai dan permukaan high-touch (bed rail, monitor, gagang pintu).', standardRef: 'PMK 27/2017 — Lingkungan', active: true, order: 1 },
    { id: 'CHK-LNG-02', categoryId: 'CAT-LNG', code: 'LNG-02', question: 'Kebersihan area rawat pasien, kamar mandi pasien, dan manajemen linen kotor.', standardRef: 'Standar PPI Lingkungan', active: true, order: 2 },
    { id: 'CHK-LNG-03', categoryId: 'CAT-LNG', code: 'LNG-03', question: 'Pengelolaan limbah infeksius (kantong kuning tertutup, terikat saat 3/4 penuh).', standardRef: 'PermenLHK 56/2015 & PPI', active: true, order: 3 },
    { id: 'CHK-LNG-04', categoryId: 'CAT-LNG', code: 'LNG-04', question: 'Pengelolaan limbah non-infeksius / domestik terpilah dengan benar (kantong hitam).', standardRef: 'Standar Pengelolaan Limbah RS', active: true, order: 4 },
    { id: 'CHK-LNG-05', categoryId: 'CAT-LNG', code: 'LNG-05', question: 'Pengelolaan benda tajam pada safety box tahan tusuk (isi <= 3/4, tidak recapping).', standardRef: 'Kewaspadaan Standar PPI', active: true, order: 5 },
    { id: 'CHK-LNG-06', categoryId: 'CAT-LNG', code: 'LNG-06', question: 'Kebersihan ruang tindakan, ruang isolasi, dan ketersediaan spill kit yang valid.', standardRef: 'SOP Pengendalian Lingkungan', active: true, order: 6 },

    // 5. Sarana dan Prasarana PPI
    { id: 'CHK-SP-01', categoryId: 'CAT-SARPRAS', code: 'SP-01', question: 'Ketersediaan handrub berbasis alkohol di setiap titik perawatan dan belum kedaluwarsa.', standardRef: 'WHO Hand Hygiene Infrastructure', active: true, order: 1 },
    { id: 'CHK-SP-02', categoryId: 'CAT-SARPRAS', code: 'SP-02', question: 'Ketersediaan wastafel bersih, air mengalir lancar, dan sabun cuci tangan cair.', standardRef: 'PMK 27/2017 — Sarana PPI', active: true, order: 2 },
    { id: 'CHK-SP-03', categoryId: 'CAT-SARPRAS', code: 'SP-03', question: 'Ketersediaan tisu sekali pakai dalam dispenser tertutup di setiap wastafel.', standardRef: 'Standar Fasilitas Kebersihan Tangan', active: true, order: 3 },
    { id: 'CHK-SP-04', categoryId: 'CAT-SARPRAS', code: 'SP-04', question: 'Ketersediaan tempat sampah medis & non-medis berpedal tertutup dengan label jelas.', standardRef: 'Standar Sarana Limbah RS', active: true, order: 4 },
    { id: 'CHK-SP-05', categoryId: 'CAT-SARPRAS', code: 'SP-05', question: 'Ketersediaan poster edukasi PPI (5 Momen, 6 Langkah, Etiket Batuk, Alur APD) terlihat jelas.', standardRef: 'Program Edukasi Komite PPI', active: true, order: 5 },
  ];
}

export function createDefaultSettings(): AppSettings {
  const year = new Date().getFullYear();
  return {
    hospitalName: 'Mayapada Hospital Kuningan',
    hospitalAddress: 'Jl. H.R. Rasuna Said Kav. C-17, Kuningan, Jakarta Selatan',
    appName: 'Dashboard Audit Supervisi PPI',
    logoDataUrl: '',
    auditPeriodLabel: `Periode Audit ${year}`,
    auditPeriodStart: `${year}-01-01`,
    auditPeriodEnd: `${year}-12-31`,
    complianceTarget: 85,
    gasWebAppUrl: (process.env.GAS_WEB_APP_URL ?? '').trim(),
    spreadsheetName: 'MHK_PPI_AUDIT_DATABASE',
    spreadsheetUrl: '',
    autoSyncGas: false,
    lastGasSyncStatus: 'idle',
  };
}

function createEmptyDatabase(): PersistedDatabase {
  return {
    users: [],
    units: createInitialMasterUnits(),
    categories: createInitialCategories(),
    checklists: createInitialChecklists(),
    audits: [],
    logs: [],
    settings: createDefaultSettings(),
    authConfig: {
      pinHash: DEFAULT_PIN_HASH,
      pinSalt: DEFAULT_PIN_SALT,
    },
  };
}

function normalizeLoadedAudit(raw: AuditRecord): AuditRecord {
  const details = Array.isArray(raw.details)
    ? raw.details.map((d) => ({
        ...d,
        answer: normalizeAnswer(d.answer),
      }))
    : [];

  const totalCompliant = details.filter((d) => d.answer === 'Patuh').length;
  const totalNonCompliant = details.filter((d) => d.answer === 'Tidak Patuh').length;
  const totalNeedsImprovement = details.filter((d) => d.answer === 'Perlu Perbaikan').length;
  const totalApplicable = totalCompliant + totalNonCompliant + totalNeedsImprovement;

  const complianceRate =
    details.length > 0
      ? totalApplicable > 0
        ? Math.round((totalCompliant / totalApplicable) * 1000) / 10
        : 0
      : typeof raw.complianceRate === 'number'
      ? raw.complianceRate
      : 0;

  return {
    ...raw,
    details,
    totalCompliant: details.length > 0 ? totalCompliant : raw.totalCompliant ?? 0,
    totalFindings: details.length > 0 ? totalNonCompliant : raw.totalFindings ?? 0,
    totalNeedsImprovement: details.length > 0 ? totalNeedsImprovement : raw.totalNeedsImprovement ?? 0,
    totalApplicable: details.length > 0 ? totalApplicable : raw.totalApplicable ?? 0,
    complianceRate,
  };
}

let memoryDb: PersistedDatabase | null = null;

export function loadDatabase(): PersistedDatabase {
  if (memoryDb) return memoryDb;
  try {
    const sourceFile = fs.existsSync(DB_FILE)
      ? DB_FILE
      : IS_VERCEL && fs.existsSync(SEED_DB_FILE)
      ? SEED_DB_FILE
      : '';
    if (sourceFile) {
      const raw = fs.readFileSync(sourceFile, 'utf-8');
      const parsed = JSON.parse(raw) as Partial<PersistedDatabase>;
      const units = (Array.isArray(parsed.units) && parsed.units.length > 0
        ? parsed.units
        : createInitialMasterUnits()
      ).map((u) => ({
        ...u,
        unitType: u.unitType || inferUnitType(u.name),
      }));

      const rawSettings: Partial<AppSettings> = parsed.settings ?? {};
      const defaultSettings = createDefaultSettings();
      const upgradedHospitalName =
        !rawSettings.hospitalName || rawSettings.hospitalName === 'Rumah Sakit Umum — Komite PPI'
          ? defaultSettings.hospitalName
          : rawSettings.hospitalName;

      memoryDb = {
        users: Array.isArray(parsed.users) ? parsed.users : [],
        units,
        categories:
          Array.isArray(parsed.categories) && parsed.categories.length > 0
            ? parsed.categories
            : createInitialCategories(),
        checklists:
          Array.isArray(parsed.checklists) && parsed.checklists.length > 0
            ? parsed.checklists
            : createInitialChecklists(),
        audits: Array.isArray(parsed.audits) ? parsed.audits.map(normalizeLoadedAudit) : [],
        logs: Array.isArray(parsed.logs) ? parsed.logs : [],
        settings: {
          ...defaultSettings,
          ...rawSettings,
          hospitalName: upgradedHospitalName,
          gasWebAppUrl: (
            rawSettings.gasWebAppUrl !== undefined
              ? rawSettings.gasWebAppUrl
              : process.env.GAS_WEB_APP_URL || ''
          ).trim(),
        },
        authConfig:
          parsed.authConfig?.pinHash && parsed.authConfig?.pinSalt
            ? parsed.authConfig
            : {
                pinHash: DEFAULT_PIN_HASH,
                pinSalt: DEFAULT_PIN_SALT,
              },
      };
    } else {
      memoryDb = createEmptyDatabase();
    }
  } catch {
    memoryDb = createEmptyDatabase();
  }

  // If ADMIN_INITIAL_PASSWORD is configured in server environment, ensure env-configured super_admin exists & overrides fallback
  const envAdminPass = (process.env.ADMIN_INITIAL_PASSWORD ?? '').trim();
  if (envAdminPass.length >= 6) {
    const existingAdmin = memoryDb.users.find((u) => u.username.toLowerCase() === 'admin');
    const { hash, salt } = hashPassword(envAdminPass);
    if (!existingAdmin) {
      memoryDb.users.push({
        id: 'USR-ADMIN-001',
        username: 'admin',
        fullName: 'Super Admin Komite PPI',
        role: 'super_admin',
        unit: 'Komite PPI',
        email: 'admin.ppi@mayapadahospital.com',
        active: true,
        createdAt: new Date().toISOString(),
        passwordHash: hash,
        passwordSalt: salt,
      });
    } else {
      existingAdmin.passwordHash = hash;
      existingAdmin.passwordSalt = salt;
      existingAdmin.role = 'super_admin';
      existingAdmin.active = true;
    }
    saveDatabase(memoryDb);
  }

  return memoryDb;
}

export function saveDatabase(db: PersistedDatabase): void {
  memoryDb = db;
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), 'utf-8');
  } catch (err) {
    console.error('Failed to persist PPI database file:', err);
  }
}

export function appendLog(
  db: PersistedDatabase,
  actor: { id: string; username: string; role: UserRole },
  action: string,
  entityType: string,
  entityId: string,
  details: string
): ActivityLogRecord {
  const entry: ActivityLogRecord = {
    id: `LOG-${Date.now()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
    timestamp: new Date().toISOString(),
    userId: actor.id,
    username: actor.username,
    role: actor.role,
    action,
    entityType,
    entityId,
    details,
  };
  db.logs.unshift(entry);
  if (db.logs.length > 600) {
    db.logs = db.logs.slice(0, 600);
  }
  return entry;
}

export function generateAuditNumber(db: PersistedDatabase, auditDate: string): string {
  const cleanDate = (auditDate || new Date().toISOString().slice(0, 10)).replace(/-/g, '');
  const prefix = `PPI-${cleanDate.slice(0, 6)}-`;
  const existing = db.audits
    .map((a) => a.auditNumber)
    .filter((n) => n.startsWith(prefix))
    .map((n) => parseInt(n.slice(prefix.length), 10))
    .filter((num) => Number.isFinite(num));
  const nextSeq = existing.length > 0 ? Math.max(...existing) + 1 : 1;
  return `${prefix}${String(nextSeq).padStart(4, '0')}`;
}

export function verifyAccessPin(pin: string): boolean {
  if (typeof pin !== 'string' || !/^\d{6}$/.test(pin)) {
    return false;
  }
  const envPin = (process.env.PPI_LOGIN_PIN ?? '').trim();
  if (/^\d{6}$/.test(envPin)) {
    try {
      const a = Buffer.from(pin, 'utf-8');
      const b = Buffer.from(envPin, 'utf-8');
      return a.length === b.length && crypto.timingSafeEqual(a, b);
    } catch {
      return false;
    }
  }
  const db = loadDatabase();
  const pinHash = db.authConfig?.pinHash || DEFAULT_PIN_HASH;
  const pinSalt = db.authConfig?.pinSalt || DEFAULT_PIN_SALT;
  return verifyPassword(pin, pinHash, pinSalt);
}

// Persistent hashed session store (only SHA-256 token hashes are stored on disk, never raw tokens)
let sessionCache: Map<string, PersistedSessionRecord> | null = null;

export function hashSessionToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function loadSessionCache(): Map<string, PersistedSessionRecord> {
  if (sessionCache) return sessionCache;
  const map = new Map<string, PersistedSessionRecord>();
  const now = Date.now();
  try {
    if (fs.existsSync(SESSIONS_FILE)) {
      const raw = fs.readFileSync(SESSIONS_FILE, 'utf-8');
      const parsed = JSON.parse(raw) as PersistedSessionRecord[];
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (item?.tokenHash && item?.userId && typeof item.expiresAt === 'number' && item.expiresAt > now) {
            map.set(item.tokenHash, item);
          }
        }
      }
    }
  } catch {
    // start fresh if session file is unreadable
  }
  sessionCache = map;
  return map;
}

function persistSessionCache(map: Map<string, PersistedSessionRecord>): void {
  const now = Date.now();
  const active: PersistedSessionRecord[] = [];
  for (const [key, val] of map.entries()) {
    if (val.expiresAt > now) {
      active.push(val);
    } else {
      map.delete(key);
    }
  }
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    fs.writeFileSync(SESSIONS_FILE, JSON.stringify(active, null, 2), 'utf-8');
  } catch (err) {
    console.error('Failed to persist session cache:', err);
  }
}

export function saveSessionRecord(
  token: string,
  userId: string,
  authMethod: 'google' | 'pin' | 'password',
  expiresAt: number
): void {
  const map = loadSessionCache();
  const tokenHash = hashSessionToken(token);
  map.set(tokenHash, { tokenHash, userId, authMethod, expiresAt });
  persistSessionCache(map);
}

export function getSessionRecord(token: string): PersistedSessionRecord | null {
  const map = loadSessionCache();
  const tokenHash = hashSessionToken(token);
  const rec = map.get(tokenHash);
  if (!rec) return null;
  if (Date.now() > rec.expiresAt) {
    map.delete(tokenHash);
    persistSessionCache(map);
    return null;
  }
  return rec;
}

// Revoked token hash cache (supports immediate server-side logout even for stateless signed tokens)
let revokedCache: Map<string, number> | null = null;

function loadRevokedCache(): Map<string, number> {
  if (revokedCache) return revokedCache;
  const map = new Map<string, number>();
  const now = Date.now();
  try {
    if (fs.existsSync(REVOKED_SESSIONS_FILE)) {
      const raw = fs.readFileSync(REVOKED_SESSIONS_FILE, 'utf-8');
      const parsed = JSON.parse(raw) as Array<{ tokenHash: string; expiresAt: number }>;
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (item?.tokenHash && typeof item.expiresAt === 'number' && item.expiresAt > now) {
            map.set(item.tokenHash, item.expiresAt);
          }
        }
      }
    }
  } catch {
    // ignore unreadable cache
  }
  revokedCache = map;
  return map;
}

function persistRevokedCache(map: Map<string, number>): void {
  const now = Date.now();
  const active: Array<{ tokenHash: string; expiresAt: number }> = [];
  for (const [tokenHash, expiresAt] of map.entries()) {
    if (expiresAt > now) {
      active.push({ tokenHash, expiresAt });
    } else {
      map.delete(tokenHash);
    }
  }
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    fs.writeFileSync(REVOKED_SESSIONS_FILE, JSON.stringify(active, null, 2), 'utf-8');
  } catch {
    // ignore persistence errors on ephemeral serverless fs
  }
}

export function isSessionTokenRevoked(token: string): boolean {
  const map = loadRevokedCache();
  const tokenHash = hashSessionToken(token);
  const exp = map.get(tokenHash);
  if (!exp) return false;
  if (Date.now() > exp) {
    map.delete(tokenHash);
    return false;
  }
  return true;
}

export function revokeSessionToken(token: string, expiresAt = Date.now() + 1000 * 60 * 60 * 24 * 7): void {
  const map = loadSessionCache();
  const tokenHash = hashSessionToken(token);
  if (map.delete(tokenHash)) {
    persistSessionCache(map);
  }
  const rev = loadRevokedCache();
  rev.set(tokenHash, expiresAt);
  persistRevokedCache(rev);
}

export function revokeSessionsByUserId(userId: string, exceptToken?: string): void {
  const map = loadSessionCache();
  const exceptHash = exceptToken ? hashSessionToken(exceptToken) : '';
  const rev = loadRevokedCache();
  let changed = false;
  let revChanged = false;
  for (const [key, rec] of map.entries()) {
    if (rec.userId === userId && key !== exceptHash) {
      map.delete(key);
      rev.set(key, rec.expiresAt);
      changed = true;
      revChanged = true;
    }
  }
  if (changed) {
    persistSessionCache(map);
  }
  if (revChanged) {
    persistRevokedCache(rev);
  }
}
