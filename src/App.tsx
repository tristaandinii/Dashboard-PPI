import React from 'react';
import { PpiProvider, usePpiStore } from './context/PpiStore';
import { canInputAudit, isAdminRole } from './types/ppi';
import { PpiLoginScreen } from './components/ppi/PpiLoginScreen';
import { PpiLayoutShell } from './components/ppi/PpiLayoutShell';
import { PpiDashboardView } from './components/ppi/PpiDashboardView';
import { PpiInputAuditView } from './components/ppi/PpiInputAuditView';
import { PpiDataAuditView } from './components/ppi/PpiDataAuditView';
import { PpiRecapReportView } from './components/ppi/PpiRecapReportView';
import { PpiMonitoringView } from './components/ppi/PpiMonitoringView';
import { PpiAnalisisTemuanView } from './components/ppi/PpiAnalisisTemuanView';
import { PpiEvaluasiFollowUpView } from './components/ppi/PpiEvaluasiFollowUpView';
import { PpiUnitManagementView } from './components/ppi/PpiUnitManagementView';
import { PpiSettingsView } from './components/ppi/PpiSettingsView';
import { PpiPanduanView } from './components/ppi/PpiPanduanView';

const PpiRouter: React.FC = () => {
  const { currentUser, activePage } = usePpiStore();

  if (!currentUser) {
    return <PpiLoginScreen />;
  }

  return (
    <PpiLayoutShell>
      {activePage === 'dashboard' && <PpiDashboardView />}
      {activePage === 'input_audit' && canInputAudit(currentUser.role) && <PpiInputAuditView />}
      {activePage === 'data_audit' && <PpiDataAuditView />}
      {activePage === 'rekapitulasi' && <PpiRecapReportView mode="rekapitulasi" />}
      {activePage === 'monitoring' && <PpiMonitoringView />}
      {activePage === 'analisis_temuan' && <PpiAnalisisTemuanView />}
      {activePage === 'evaluasi_tl' && <PpiEvaluasiFollowUpView />}
      {activePage === 'manajemen_unit' && <PpiUnitManagementView />}
      {activePage === 'laporan' && <PpiRecapReportView mode="laporan" />}
      {activePage === 'pengaturan' && isAdminRole(currentUser.role) && <PpiSettingsView />}
      {activePage === 'panduan' && <PpiPanduanView />}
    </PpiLayoutShell>
  );
};

export default function App() {
  return (
    <PpiProvider>
      <PpiRouter />
    </PpiProvider>
  );
}
