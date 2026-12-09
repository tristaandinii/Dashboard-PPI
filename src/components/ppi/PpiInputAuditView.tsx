import React, { useEffect, useMemo, useState } from 'react';
import {
  Camera,
  CheckCircle2,
  ClipboardCheck,
  Save,
  Send,
  Trash2,
  Wrench,
} from 'lucide-react';
import { usePpiStore } from '../../context/PpiStore';
import {
  normalizeAnswer,
  type AuditShift,
  type ChecklistAnswer,
  type DigitalSignatureRecord,
} from '../../types/ppi';
import { DigitalSignaturePad } from './DigitalSignaturePad';

interface DraftChecklistRow {
  checklistId: string;
  code: string;
  question: string;
  standardRef: string;
  answer: ChecklistAnswer;
  note: string;
  finding: string;
  recommendation: string;
  photoDataUrl?: string;
}

function readImageAsCompressedDataUrl(file: File, maxDim = 1280): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
        const w = Math.max(1, Math.round(img.width * scale));
        const h = Math.max(1, Math.round(img.height * scale));
        const canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext('2d');
        if (!ctx) return reject(new Error('Canvas tidak tersedia'));
        ctx.drawImage(img, 0, 0, w, h);
        resolve(canvas.toDataURL('image/jpeg', 0.82));
      };
      img.onerror = () => reject(new Error('Gagal membaca file gambar.'));
      img.src = String(reader.result);
    };
    reader.onerror = () => reject(new Error('Gagal memuat gambar.'));
    reader.readAsDataURL(file);
  });
}

const ANSWER_OPTIONS: Array<{
  value: Exclude<ChecklistAnswer, ''>;
  label: string;
  activeClass: string;
}> = [
  { value: 'Patuh', label: 'Patuh', activeClass: 'bg-[#16A36A] text-white border-[#16A36A]' },
  { value: 'Tidak Patuh', label: 'Tidak Patuh', activeClass: 'bg-[#F04452] text-white border-[#F04452]' },
  { value: 'Perlu Perbaikan', label: 'Perlu Perbaikan', activeClass: 'bg-[#F5A623] text-white border-[#F5A623]' },
  { value: 'Tidak Berlaku', label: 'Tidak Berlaku', activeClass: 'bg-[#94A3B8] text-white border-[#94A3B8]' },
];

export const PpiInputAuditView: React.FC = () => {
  const {
    currentUser,
    state,
    nextAuditNumber,
    editingAudit,
    setEditingAudit,
    setActivePage,
    refreshState,
    notify,
    apiFetch,
    getNextAuditNumberForDate,
  } = usePpiStore();

  const activeUnits = useMemo(() => (state?.units ?? []).filter((u) => u.active), [state?.units]);
  const activeCategories = useMemo(
    () => (state?.categories ?? []).filter((c) => c.active),
    [state?.categories]
  );

  const [auditNumber, setAuditNumber] = useState(editingAudit?.auditNumber || nextAuditNumber);
  const [auditDate, setAuditDate] = useState(
    editingAudit?.auditDate || new Date().toISOString().slice(0, 10)
  );
  const [auditTime, setAuditTime] = useState(
    editingAudit?.auditTime || new Date().toTimeString().slice(0, 5)
  );
  const [shift, setShift] = useState<AuditShift>(editingAudit?.shift || 'Pagi');
  const [unitId, setUnitId] = useState(editingAudit?.unitId || activeUnits[0]?.id || '');
  const [categoryId, setCategoryId] = useState(
    editingAudit?.categoryId || activeCategories[0]?.id || ''
  );
  const [auditedStaffName, setAuditedStaffName] = useState(editingAudit?.auditedStaffName || '');
  const [notes, setNotes] = useState(editingAudit?.notes || '');
  const [findingsSummary, setFindingsSummary] = useState(editingAudit?.findingsSummary || '');
  const [recommendation, setRecommendation] = useState(editingAudit?.recommendation || '');
  const [photoDataUrl, setPhotoDataUrl] = useState(editingAudit?.photoDataUrl || '');
  const [photoCaption, setPhotoCaption] = useState(editingAudit?.photoCaption || '');
  const [repairNotes, setRepairNotes] = useState(editingAudit?.repairNotes || '');
  const [repairPhotoDataUrl, setRepairPhotoDataUrl] = useState(editingAudit?.repairPhotoDataUrl || '');
  const [repairPhotoCaption, setRepairPhotoCaption] = useState(editingAudit?.repairPhotoCaption || '');

  const [rows, setRows] = useState<DraftChecklistRow[]>([]);
  const [auditorSig, setAuditorSig] = useState<DigitalSignatureRecord | undefined>(
    editingAudit?.signatures.auditor
  );
  const [unitPicSig, setUnitPicSig] = useState<DigitalSignatureRecord | undefined>(
    editingAudit?.signatures.unitPic
  );
  const [submitting, setSubmitting] = useState(false);

  const selectedUnit = useMemo(() => activeUnits.find((u) => u.id === unitId), [activeUnits, unitId]);

  // Update auto audit number when date changes on new audit
  useEffect(() => {
    if (!editingAudit && auditDate) {
      void getNextAuditNumberForDate(auditDate).then((num) => {
        if (num) setAuditNumber(num);
      });
    }
  }, [auditDate, editingAudit, getNextAuditNumberForDate]);

  // Build checklist rows when category changes (NEVER auto-fill 'Patuh' — starts empty '')
  useEffect(() => {
    if (!categoryId || !state) return;
    if (editingAudit && editingAudit.categoryId === categoryId && editingAudit.details.length > 0) {
      setRows(
        editingAudit.details.map((d, idx) => ({
          checklistId: d.checklistId,
          code: `Q-${idx + 1}`,
          question: d.question,
          standardRef: '',
          answer: normalizeAnswer(d.answer),
          note: d.note || '',
          finding: d.finding || '',
          recommendation: d.recommendation || '',
          photoDataUrl: d.photoDataUrl,
        }))
      );
      return;
    }

    const catItems = state.checklists
      .filter((c) => c.categoryId === categoryId && c.active)
      .sort((a, b) => a.order - b.order);

    setRows(
      catItems.map((item) => ({
        checklistId: item.id,
        code: item.code,
        question: item.question,
        standardRef: item.standardRef,
        answer: '',
        note: '',
        finding: '',
        recommendation: '',
      }))
    );
  }, [categoryId, editingAudit, state]);

  // Live exact compliance calculation
  const liveScore = useMemo(() => {
    const patuh = rows.filter((r) => r.answer === 'Patuh').length;
    const tidakPatuh = rows.filter((r) => r.answer === 'Tidak Patuh').length;
    const perluPerbaikan = rows.filter((r) => r.answer === 'Perlu Perbaikan').length;
    const tidakBerlaku = rows.filter((r) => r.answer === 'Tidak Berlaku').length;
    const belumDinilai = rows.filter((r) => !r.answer).length;
    const applicable = patuh + tidakPatuh + perluPerbaikan;
    const complianceRate =
      applicable > 0 ? Math.round((patuh / applicable) * 1000) / 10 : 0;
    return { patuh, tidakPatuh, perluPerbaikan, tidakBerlaku, belumDinilai, applicable, complianceRate };
  }, [rows]);

  const updateRow = (idx: number, patch: Partial<DraftChecklistRow>) => {
    setRows((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)));
  };

  const handleRowPhoto = async (idx: number, file: File | undefined) => {
    if (!file) return;
    try {
      const dataUrl = await readImageAsCompressedDataUrl(file);
      updateRow(idx, { photoDataUrl: dataUrl });
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Gagal memuat foto item.');
    }
  };

  const handleSubmit = async (targetStatus: 'Draft' | 'Terkirim') => {
    if (!unitId) return notify('error', 'Pilih unit rumah sakit yang diaudit.');
    if (!categoryId) return notify('error', 'Pilih kategori audit terlebih dahulu.');

    if (targetStatus === 'Terkirim') {
      if (liveScore.belumDinilai > 0) {
        return notify(
          'error',
          `Masih ada ${liveScore.belumDinilai} item checklist belum dinilai. Lengkapi penilaian atau simpan sebagai Draft.`
        );
      }
      if (!auditorSig?.signaturePng || !unitPicSig?.signaturePng) {
        return notify(
          'error',
          'Tanda tangan digital Auditor/IPCN dan Penanggung Jawab Unit wajib dibubuhkan sebelum mengirim audit final.'
        );
      }
    }

    setSubmitting(true);
    const payload = {
      auditNumber,
      auditDate,
      auditTime,
      shift,
      auditorName: currentUser?.fullName || '',
      unitId,
      categoryId,
      auditedStaffName: auditedStaffName.trim() || selectedUnit?.picName || 'Penanggung Jawab Unit',
      status: targetStatus,
      notes,
      findingsSummary,
      recommendation,
      photoDataUrl: photoDataUrl || null,
      photoCaption,
      repairNotes,
      repairPhotoDataUrl: repairPhotoDataUrl || null,
      repairPhotoCaption,
      details: rows.map((r) => ({
        checklistId: r.checklistId,
        question: r.question,
        answer: r.answer,
        note: r.note,
        finding: r.finding,
        recommendation: r.recommendation,
        photoDataUrl: r.photoDataUrl,
      })),
      signatures: {
        auditor: auditorSig,
        unitPic: unitPicSig,
      },
    };

    const url = editingAudit ? `/api/audits/${editingAudit.id}` : '/api/audits';
    const method = editingAudit ? 'PUT' : 'POST';
    const res = await apiFetch<{ ok: true }>(url, { method, body: JSON.stringify(payload) });
    setSubmitting(false);

    if (res.ok) {
      notify(
        'success',
        targetStatus === 'Draft'
          ? 'Draft audit berhasil disimpan.'
          : `Audit supervisi ${auditNumber} berhasil dikirim.`
      );
      setEditingAudit(null);
      await refreshState();
      setActivePage('data_audit');
    } else {
      notify('error', res.error || 'Gagal menyimpan data audit.');
    }
  };

  return (
    <div className="space-y-5">
      {/* Header Banner */}
      <section className="glass-header p-5 sm:p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <div className="w-11 h-11 rounded-[16px] bg-gradient-to-br from-[#064B78] to-[#159D98] text-white flex items-center justify-center shadow-md shrink-0">
            <ClipboardCheck className="w-5 h-5" />
          </div>
          <div>
            <p className="text-[11px] font-bold text-[#159D98]">FORMULIR SUPERVISI KLINIS PPI</p>
            <h1 className="text-lg sm:text-xl font-extrabold text-[#064B78] font-display">
              {editingAudit ? `Edit Audit — ${editingAudit.auditNumber}` : 'Input Audit Supervisi PPI'}
            </h1>
            <p className="text-xs text-[#78909C] mt-0.5">
              Item checklist tidak otomatis dinilai Patuh; kepatuhan dihitung otomatis dari item yang berlaku.
            </p>
          </div>
        </div>
        <div className="rounded-[18px] bg-white/80 border border-white px-4 py-2.5 text-right shrink-0 shadow-sm">
          <p className="text-[10.5px] font-bold text-[#78909C]">ID AUDIT OTOMATIS</p>
          <p className="text-sm font-extrabold font-mono tabular-nums text-[#064B78]">
            {auditNumber || 'PPI-AUTO'}
          </p>
        </div>
      </section>

      {/* Section 1: Audit Metadata */}
      <section className="glass-card p-5 space-y-4">
        <h2 className="text-sm font-bold text-[#064B78] font-display">1. Informasi Umum Audit</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
          <div>
            <label className="block text-xs font-semibold text-[#163B55] mb-1">Tanggal Audit *</label>
            <input
              type="date"
              value={auditDate}
              onChange={(e) => setAuditDate(e.target.value)}
              className="glass-input w-full px-3 py-2.5 text-xs font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-[#163B55] mb-1">Waktu Audit</label>
            <input
              type="time"
              value={auditTime}
              onChange={(e) => setAuditTime(e.target.value)}
              className="glass-input w-full px-3 py-2.5 text-xs font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-[#163B55] mb-1">Shift Dinas</label>
            <select
              value={shift}
              onChange={(e) => setShift(e.target.value as AuditShift)}
              className="glass-input w-full px-3 py-2.5 text-xs font-semibold"
            >
              <option value="Pagi">Pagi</option>
              <option value="Siang">Siang</option>
              <option value="Malam">Malam</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-semibold text-[#163B55] mb-1">Nama Auditor / IPCN</label>
            <input
              type="text"
              readOnly
              value={currentUser?.fullName || ''}
              className="glass-input w-full px-3 py-2.5 text-xs bg-white/40 text-[#78909C]"
            />
          </div>

          <div className="sm:col-span-2">
            <label className="block text-xs font-semibold text-[#163B55] mb-1">Unit yang Diaudit *</label>
            <select
              value={unitId}
              onChange={(e) => setUnitId(e.target.value)}
              className="glass-input w-full px-3 py-2.5 text-xs font-semibold"
            >
              <option value="">-- Pilih Unit Rumah Sakit --</option>
              {activeUnits.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.name} {u.unitType ? `(${u.unitType})` : ''}
                </option>
              ))}
            </select>
          </div>

          <div className="sm:col-span-2">
            <label className="block text-xs font-semibold text-[#163B55] mb-1">Kategori Audit PPI *</label>
            <select
              value={categoryId}
              onChange={(e) => setCategoryId(e.target.value)}
              className="glass-input w-full px-3 py-2.5 text-xs font-semibold"
            >
              <option value="">-- Pilih Kategori Audit --</option>
              {activeCategories.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          </div>

          <div className="sm:col-span-2">
            <label className="block text-xs font-semibold text-[#163B55] mb-1">
              Nama Petugas / Penanggung Jawab Unit (Opsional)
            </label>
            <input
              type="text"
              value={auditedStaffName}
              onChange={(e) => setAuditedStaffName(e.target.value)}
              placeholder={selectedUnit?.picName || 'Nama kepala ruangan / petugas jaga'}
              className="glass-input w-full px-3 py-2.5 text-xs"
            />
          </div>

          <div className="sm:col-span-2">
            <label className="block text-xs font-semibold text-[#163B55] mb-1">Keterangan Tambahan</label>
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Catatan kondisi ruangan atau konteks supervisi..."
              className="glass-input w-full px-3 py-2.5 text-xs"
            />
          </div>
        </div>
      </section>

      {/* Section 2: Dynamic 4-Status Checklist & Live Compliance Bar */}
      <section className="glass-card p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-[#064B78]/10">
          <div>
            <h2 className="text-sm font-bold text-[#064B78] font-display">
              2. Checklist Penilaian Dinamis ({rows.length} Item)
            </h2>
            <p className="text-xs text-[#78909C] mt-0.5">
              Rumus otomatis: (Patuh ÷ Item Berlaku) × 100% — Tidak Berlaku dikeluarkan dari pembagi.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs font-mono tabular-nums">
            <span className="font-bold text-[#16A36A]">Patuh: {liveScore.patuh}</span>
            <span className="font-bold text-[#F04452]">Tidak Patuh: {liveScore.tidakPatuh}</span>
            <span className="font-bold text-[#D9820B]">Perbaikan: {liveScore.perluPerbaikan}</span>
            <span className="font-semibold text-[#94A3B8]">Tdk Berlaku: {liveScore.tidakBerlaku}</span>
            <span className="rounded-full bg-[#064B78] text-white px-3.5 py-1 font-extrabold">
              Kepatuhan: {liveScore.complianceRate}%
            </span>
          </div>
        </div>

        {rows.length === 0 ? (
          <div className="py-8 text-center text-xs text-[#78909C]">
            Pilih kategori audit untuk menampilkan daftar indikator checklist.
          </div>
        ) : (
          <div className="space-y-3">
            {rows.map((row, idx) => {
              const showIssueInputs = row.answer === 'Tidak Patuh' || row.answer === 'Perlu Perbaikan';
              return (
                <div
                  key={row.checklistId}
                  className="rounded-[18px] bg-white/68 border border-white/90 p-4 space-y-3"
                >
                  <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <p className="text-xs font-bold text-[#064B78] leading-relaxed">
                        <span className="font-mono text-[#159D98] mr-1.5">{idx + 1}.</span>
                        {row.question}
                      </p>
                      {row.standardRef && (
                        <p className="text-[11px] text-[#78909C] mt-0.5">{row.standardRef}</p>
                      )}
                    </div>

                    {/* 4-Status Segmented Controls */}
                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      {ANSWER_OPTIONS.map((opt) => {
                        const selected = row.answer === opt.value;
                        return (
                          <button
                            key={opt.value}
                            type="button"
                            onClick={() => updateRow(idx, { answer: opt.value })}
                            className={`px-3 py-1.5 rounded-full text-[11px] font-bold border transition-all ${
                              selected
                                ? `${opt.activeClass} shadow-sm`
                                : 'bg-white/80 text-[#163B55] border-[#064B78]/12 hover:bg-white'
                            }`}
                          >
                            {opt.label}
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Per-item notes / finding / recommendation / photo */}
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 pt-1">
                    <input
                      type="text"
                      value={row.note}
                      onChange={(e) => updateRow(idx, { note: e.target.value })}
                      placeholder="Catatan pengamatan item..."
                      className="glass-input px-3 py-2 text-xs"
                    />
                    {showIssueInputs && (
                      <>
                        <input
                          type="text"
                          value={row.finding}
                          onChange={(e) => updateRow(idx, { finding: e.target.value })}
                          placeholder="Detail temuan spesifik..."
                          className="glass-input px-3 py-2 text-xs border-[#F04452]/30"
                        />
                        <input
                          type="text"
                          value={row.recommendation}
                          onChange={(e) => updateRow(idx, { recommendation: e.target.value })}
                          placeholder="Rekomendasi perbaikan item..."
                          className="glass-input px-3 py-2 text-xs border-[#F5A623]/30"
                        />
                      </>
                    )}
                    <div className="flex items-center gap-2">
                      <label className="glass-btn px-3 py-1.5 text-[11px] font-semibold cursor-pointer">
                        <Camera className="w-3.5 h-3.5 text-[#1687B8]" />
                        <span>{row.photoDataUrl ? 'Ganti Foto' : 'Foto Bukti'}</span>
                        <input
                          type="file"
                          accept="image/*"
                          className="hidden"
                          onChange={(e) => void handleRowPhoto(idx, e.target.files?.[0])}
                        />
                      </label>
                      {row.photoDataUrl && (
                        <div className="flex items-center gap-1.5">
                          <img
                            src={row.photoDataUrl}
                            alt="Foto item"
                            className="w-8 h-8 rounded-lg object-cover border border-white"
                          />
                          <button
                            type="button"
                            onClick={() => updateRow(idx, { photoDataUrl: undefined })}
                            className="text-[#F04452] hover:text-[#C81E2B]"
                            aria-label="Hapus foto item"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Section 3: Summary Findings, Recommendations & Dokumentasi Perbaikan */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="glass-card p-5 space-y-3.5">
          <h2 className="text-sm font-bold text-[#064B78] font-display">
            3. Ringkasan Temuan &amp; Dokumentasi Lapangan
          </h2>
          <div>
            <label className="block text-xs font-semibold text-[#163B55] mb-1">Ringkasan Temuan Audit</label>
            <textarea
              rows={3}
              value={findingsSummary}
              onChange={(e) => setFindingsSummary(e.target.value)}
              placeholder="Tuliskan ringkasan temuan utama di unit..."
              className="glass-input w-full px-3 py-2 text-xs"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-[#163B55] mb-1">Rekomendasi Perbaikan</label>
            <textarea
              rows={3}
              value={recommendation}
              onChange={(e) => setRecommendation(e.target.value)}
              placeholder="Saran tindak lanjut konkret untuk unit..."
              className="glass-input w-full px-3 py-2 text-xs"
            />
          </div>
          <div className="flex flex-wrap items-center gap-3 pt-1">
            <label className="glass-btn px-3.5 py-2 text-xs font-semibold cursor-pointer">
              <Camera className="w-3.5 h-3.5 text-[#1687B8]" />
              <span>{photoDataUrl ? 'Ganti Foto Temuan' : 'Unggah Foto Temuan'}</span>
              <input
                type="file"
                accept="image/*"
                className="hidden"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  try {
                    setPhotoDataUrl(await readImageAsCompressedDataUrl(file));
                  } catch {
                    notify('error', 'Gagal memproses foto temuan.');
                  }
                }}
              />
            </label>
            {photoDataUrl && (
              <button
                type="button"
                onClick={() => setPhotoDataUrl('')}
                className="text-xs font-semibold text-[#F04452]"
              >
                Hapus Foto
              </button>
            )}
          </div>
          {photoDataUrl && (
            <div className="space-y-2">
              <img
                src={photoDataUrl}
                alt="Dokumentasi temuan"
                className="w-full max-h-52 object-cover rounded-[16px] border border-white"
              />
              <input
                type="text"
                value={photoCaption}
                onChange={(e) => setPhotoCaption(e.target.value)}
                placeholder="Keterangan foto temuan..."
                className="glass-input w-full px-3 py-2 text-xs"
              />
            </div>
          )}
        </div>

        {/* Dokumentasi Perbaikan Section */}
        <div className="glass-card p-5 space-y-3.5">
          <div className="flex items-center gap-2">
            <Wrench className="w-4 h-4 text-[#159D98]" />
            <h2 className="text-sm font-bold text-[#064B78] font-display">
              4. Dokumentasi Perbaikan (Opsional)
            </h2>
          </div>
          <p className="text-xs text-[#78909C]">
            Lampirkan bukti foto dan catatan perbaikan jika unit langsung menindaklanjuti temuan di tempat.
          </p>
          <div>
            <label className="block text-xs font-semibold text-[#163B55] mb-1">Catatan Perbaikan</label>
            <textarea
              rows={3}
              value={repairNotes}
              onChange={(e) => setRepairNotes(e.target.value)}
              placeholder="Uraian perbaikan yang telah dilakukan oleh unit..."
              className="glass-input w-full px-3 py-2 text-xs"
            />
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <label className="glass-btn px-3.5 py-2 text-xs font-semibold cursor-pointer">
              <Camera className="w-3.5 h-3.5 text-[#16A36A]" />
              <span>{repairPhotoDataUrl ? 'Ganti Foto Perbaikan' : 'Unggah Foto Bukti Perbaikan'}</span>
              <input
                type="file"
                accept="image/*"
                className="hidden"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  try {
                    setRepairPhotoDataUrl(await readImageAsCompressedDataUrl(file));
                  } catch {
                    notify('error', 'Gagal memproses foto perbaikan.');
                  }
                }}
              />
            </label>
            {repairPhotoDataUrl && (
              <button
                type="button"
                onClick={() => setRepairPhotoDataUrl('')}
                className="text-xs font-semibold text-[#F04452]"
              >
                Hapus Foto
              </button>
            )}
          </div>
          {repairPhotoDataUrl && (
            <div className="space-y-2">
              <img
                src={repairPhotoDataUrl}
                alt="Dokumentasi perbaikan"
                className="w-full max-h-52 object-cover rounded-[16px] border border-white"
              />
              <input
                type="text"
                value={repairPhotoCaption}
                onChange={(e) => setRepairPhotoCaption(e.target.value)}
                placeholder="Keterangan foto perbaikan..."
                className="glass-input w-full px-3 py-2 text-xs"
              />
            </div>
          )}
        </div>
      </section>

      {/* Section 5: Digital Signatures */}
      <section className="glass-card p-5 space-y-4">
        <div>
          <h2 className="text-sm font-bold text-[#064B78] font-display">
            5. Pengesahan Tanda Tangan Digital
          </h2>
          <p className="text-xs text-[#78909C] mt-0.5">
            Tanda tangan disimpan sebagai gambar PNG terhubung dengan ID Audit dan ditampilkan di laporan PDF.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <DigitalSignaturePad
            title="Tanda Tangan Auditor / IPCN"
            signerType="auditor"
            defaultSignerName={currentUser?.fullName || ''}
            defaultSignerTitle="IPCN / Auditor PPI"
            defaultUnitName={currentUser?.unit || 'Komite PPI'}
            value={auditorSig}
            onChange={setAuditorSig}
          />
          <DigitalSignaturePad
            title="Tanda Tangan Penanggung Jawab Unit"
            signerType="unit_pic"
            defaultSignerName={auditedStaffName || selectedUnit?.picName || ''}
            defaultSignerTitle="Penanggung Jawab Unit"
            defaultUnitName={selectedUnit?.name || ''}
            value={unitPicSig}
            onChange={setUnitPicSig}
          />
        </div>
      </section>

      {/* Action Footer */}
      <section className="glass-strong rounded-[22px] p-4 flex flex-col sm:flex-row items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs text-[#163B55]">
          <CheckCircle2 className="w-4 h-4 text-[#159D98]" />
          <span>
            {liveScore.belumDinilai > 0
              ? `${liveScore.belumDinilai} item belum dinilai · Anda dapat menyimpan sebagai Draft.`
              : `Seluruh item dinilai · Skor Kepatuhan ${liveScore.complianceRate}%.`}
          </span>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          {editingAudit && (
            <button
              type="button"
              onClick={() => {
                setEditingAudit(null);
                setActivePage('data_audit');
              }}
              className="glass-btn px-4 py-2.5 text-xs font-semibold"
            >
              Batal Edit
            </button>
          )}
          <button
            type="button"
            disabled={submitting}
            onClick={() => void handleSubmit('Draft')}
            className="glass-btn px-4 py-2.5 text-xs font-bold text-[#064B78] disabled:opacity-50"
          >
            <Save className="w-4 h-4 text-[#1687B8]" />
            Simpan Draft
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={() => void handleSubmit('Terkirim')}
            className="glass-btn-primary px-5 py-2.5 text-xs font-bold disabled:opacity-50"
          >
            <Send className="w-4 h-4" />
            {submitting ? 'Menyimpan...' : 'Submit Audit Final'}
          </button>
        </div>
      </section>
    </div>
  );
};
