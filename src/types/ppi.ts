export type UserRole = 'super_admin' | 'admin' | 'auditor' | 'viewer';

export type ChecklistAnswer =
  | 'Patuh'
  | 'Tidak Patuh'
  | 'Perlu Perbaikan'
  | 'Tidak Berlaku'
  | '';

export type AuditStatus = 'Draft' | 'Terkirim';

export type AuditShift = 'Pagi' | 'Siang' | 'Malam';

export type FollowUpStatus =
  | 'Belum Ditindaklanjuti'
  | 'Dalam Proses'
  | 'Menunggu Verifikasi'
  | 'Selesai';

export type NavPage =
  | 'dashboard'
  | 'input_audit'
  | 'data_audit'
  | 'rekapitulasi'
  | 'monitoring'
  | 'analisis_temuan'
  | 'evaluasi_tl'
  | 'manajemen_unit'
  | 'laporan'
  | 'pengaturan'
  | 'panduan';

export type PeriodFilterMode = 'all' | 'month' | 'quarter' | 'semester' | 'year';

export interface UserAccount {
  id: string;
  username: string;
  fullName: string;
  role: UserRole;
  unit: string;
  email: string;
  active: boolean;
  createdAt: string;
  lastLoginAt?: string;
  authProvider?: 'google' | 'pin' | 'password';
  avatarUrl?: string;
}

export interface MasterUnit {
  id: string;
  code: string;
  name: string;
  unitType?: string;
  floorOrArea: string;
  picName: string;
  active: boolean;
}

export interface MasterCategory {
  id: string;
  code: string;
  name: string;
  description: string;
  active: boolean;
}

export interface MasterChecklistItem {
  id: string;
  categoryId: string;
  code: string;
  question: string;
  standardRef: string;
  active: boolean;
  order: number;
}

export interface AuditDetailItem {
  id: string;
  auditId: string;
  checklistId: string;
  categoryId: string;
  question: string;
  answer: ChecklistAnswer;
  note: string;
  finding?: string;
  recommendation?: string;
  photoDataUrl?: string;
}

export interface DigitalSignatureRecord {
  id: string;
  auditId: string;
  signerType: 'auditor' | 'unit_pic';
  signerName: string;
  signerTitle?: string;
  unitName: string;
  signedAt: string;
  signaturePng: string; // data:image/png;base64,...
}

export interface FollowUpHistoryEntry {
  timestamp: string;
  actorName: string;
  status: FollowUpStatus;
  note: string;
}

export interface FollowUpRecord {
  id: string;
  auditId: string;
  status: FollowUpStatus;
  actionTaken: string;
  picName: string;
  targetDate: string;
  completedDate: string;
  evidencePhotoDataUrl?: string;
  verifiedBy?: string;
  verifiedAt?: string;
  verificationNotes?: string;
  updatedBy: string;
  updatedAt: string;
  history?: FollowUpHistoryEntry[];
}

export interface AuditRecord {
  id: string;
  auditNumber: string;
  auditDate: string; // YYYY-MM-DD
  auditTime?: string; // HH:mm
  shift?: AuditShift;
  auditorId: string;
  auditorName: string;
  unitId: string;
  unitName: string;
  auditedStaffName: string;
  categoryId: string;
  categoryName: string;
  status: AuditStatus;
  notes?: string;
  findingsSummary: string;
  recommendation: string;
  photoDataUrl?: string;
  photoCaption?: string;
  repairNotes?: string;
  repairPhotoDataUrl?: string;
  repairPhotoCaption?: string;
  totalApplicable: number;
  totalCompliant: number;
  totalFindings: number; // Tidak Patuh
  totalNeedsImprovement: number; // Perlu Perbaikan
  complianceRate: number; // 0-100
  followUpStatus: FollowUpStatus;
  createdAt: string;
  updatedAt: string;
  details: AuditDetailItem[];
  signatures: {
    auditor?: DigitalSignatureRecord;
    unitPic?: DigitalSignatureRecord;
  };
  followUp?: FollowUpRecord;
}

export interface ActivityLogRecord {
  id: string;
  timestamp: string;
  userId: string;
  username: string;
  role: UserRole;
  action: string;
  entityType: string;
  entityId: string;
  details: string;
}

export interface AppSettings {
  hospitalName: string;
  hospitalAddress: string;
  appName: string;
  logoDataUrl: string;
  auditPeriodLabel: string;
  auditPeriodStart: string;
  auditPeriodEnd: string;
  complianceTarget: number;
  gasWebAppUrl: string;
  spreadsheetName?: string;
  spreadsheetUrl?: string;
  autoSyncGas: boolean;
  lastGasSyncAt?: string;
  lastGasSyncStatus?: 'idle' | 'syncing' | 'success' | 'error';
  lastGasSyncMessage?: string;
  updatedAt?: number;
}

export interface FullAppState {
  users: UserAccount[];
  units: MasterUnit[];
  categories: MasterCategory[];
  checklists: MasterChecklistItem[];
  audits: AuditRecord[];
  logs: ActivityLogRecord[];
  settings: AppSettings;
}

export interface NavFilterPreset {
  unitId?: string;
  categoryId?: string;
  followUpStatus?: FollowUpStatus | 'ALL' | 'OPEN';
  onlyNonCompliant?: boolean;
  onlyNeedsImprovement?: boolean;
  search?: string;
}

export function isAdminRole(role?: UserRole): boolean {
  return role === 'super_admin' || role === 'admin';
}

export function isSuperAdminRole(role?: UserRole): boolean {
  return role === 'super_admin';
}

export function canInputAudit(role?: UserRole): boolean {
  return role === 'super_admin' || role === 'admin' || role === 'auditor';
}

export function getRoleLabel(role: UserRole): string {
  switch (role) {
    case 'super_admin':
      return 'Super Admin';
    case 'admin':
      return 'Admin / IPCN';
    case 'auditor':
      return 'Auditor';
    case 'viewer':
      return 'Viewer';
  }
}

export function normalizeAnswer(raw: string | undefined | null): ChecklistAnswer {
  if (!raw) return '';
  const trimmed = raw.trim();
  if (trimmed === 'Patuh' || trimmed === 'Sesuai') return 'Patuh';
  if (trimmed === 'Tidak Patuh' || trimmed === 'Tidak Sesuai') return 'Tidak Patuh';
  if (trimmed === 'Perlu Perbaikan') return 'Perlu Perbaikan';
  if (trimmed === 'Tidak Berlaku' || trimmed === 'N/A') return 'Tidak Berlaku';
  return '';
}
