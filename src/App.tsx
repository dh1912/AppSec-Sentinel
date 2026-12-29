import { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BookOpen,
  Download,
  FileCheck2,
  LogOut,
  Menu,
  ShieldBan,
  SlidersHorizontal,
  Zap,
} from 'lucide-react';
import { AccountModal } from './components/AccountModal';
import { LoginView } from './components/LoginView';
import { Sidebar, type NavItem } from './components/Sidebar';
import { useAlertsStream } from './hooks/useAlertsStream';
import { useAuth } from './hooks/useAuth';
import { useSentinelActions } from './hooks/useSentinelActions';
import { useSentinelApi } from './hooks/useSentinelApi';
import type { SentinelSnapshot } from './types';

const FirewallPanel = lazy(() => import('./pages/FirewallPanel').then((m) => ({ default: m.FirewallPanel })));
const FimVulnPanel = lazy(() => import('./pages/FimVulnPanel').then((m) => ({ default: m.FimVulnPanel })));
const OverviewPanel = lazy(() => import('./pages/OverviewPanel').then((m) => ({ default: m.OverviewPanel })));
const RoadmapBlueprintPanel = lazy(() =>
  import('./pages/RoadmapBlueprintPanel').then((m) => ({ default: m.RoadmapBlueprintPanel })),
);
const RulesPanel = lazy(() => import('./pages/RulesPanel').then((m) => ({ default: m.RulesPanel })));

type TabId = 'overview' | 'firewall' | 'fim' | 'rules' | 'roadmap';

const NAV_ITEMS: Array<NavItem<TabId>> = [
  { id: 'overview', label: 'Tổng quan & Cảnh báo', icon: Activity },
  { id: 'firewall', label: 'Firewall & WAF', icon: ShieldBan },
  { id: 'fim', label: 'Toàn vẹn tệp & Lỗ hổng', icon: FileCheck2 },
  { id: 'rules', label: 'Quy tắc phát hiện', icon: SlidersHorizontal },
  { id: 'roadmap', label: 'Lộ trình & Mã Python', icon: BookOpen },
];

const EMPTY_SNAPSHOT: SentinelSnapshot = {
  dataSourceMode: 'simulation',
  fastapiConfigured: false,
  events: [],
  blockedIps: [],
  whitelist: [],
  fimFiles: [],
  vulns: [],
  rules: [],
  trafficSeries: [],
  roadmap: [],
  stats: {
    totalEvents24h: 0,
    criticalAlerts: 0,
    activeBlockedIps: 0,
    fimAlerts: 0,
    openVulns: 0,
  },
};

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [snapshot, setSnapshot] = useState<SentinelSnapshot>(EMPTY_SNAPSHOT);
  const [loading, setLoading] = useState(true);
  const [streamConnected, setStreamConnected] = useState(false);
  const [backendUnavailable, setBackendUnavailable] = useState<{ active: boolean; message: string }>({
    active: false,
    message: '',
  });
  const [lastSnapshotAt, setLastSnapshotAt] = useState<string | null>(null);
  const [accountModalOpen, setAccountModalOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(true);
  const [toast, setToast] = useState<{ kind: 'info' | 'error'; message: string } | null>(null);

  const showToast = useCallback((message: string, kind: 'info' | 'error' = 'info') => {
    setToast({ kind, message });
  }, []);

  const clearSessionView = useCallback(() => {
    setStreamConnected(false);
    setBackendUnavailable({ active: false, message: '' });
    setLastSnapshotAt(null);
    setAccountModalOpen(false);
    setSnapshot(EMPTY_SNAPSHOT);
  }, []);

  const handleSnapshotReceived = useCallback((nextSnapshot: SentinelSnapshot) => {
    setSnapshot(nextSnapshot);
    setLastSnapshotAt(new Date().toLocaleTimeString('vi-VN'));
  }, []);

  const handleBackendUnavailableChange = useCallback((unavailable: boolean, message?: string) => {
    setBackendUnavailable({
      active: unavailable,
      message: unavailable ? message || 'Backend không khả dụng' : '',
    });
  }, []);

  const auth = useAuth({ onSessionCleared: clearSessionView, onToast: showToast });

  const { authFetch } = useSentinelApi({
    authToken: auth.authToken,
    onUnauthorized: auth.handleSessionExpired,
  });

  useAlertsStream({
    authToken: auth.authToken,
    authFetch,
    onSnapshot: handleSnapshotReceived,
    onLoadingChange: setLoading,
    onStreamStatusChange: setStreamConnected,
    onBackendUnavailableChange: handleBackendUnavailableChange,
    onUnauthorized: auth.handleSessionExpired,
    onToast: showToast,
  });

  const actions = useSentinelActions({
    snapshot,
    authFetch,
    onSnapshot: handleSnapshotReceived,
    onToast: showToast,
  });

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  useEffect(() => {
    if (snapshot.dataSourceMode === 'fastapi' && activeTab === 'roadmap') {
      setActiveTab('overview');
    }
  }, [snapshot.dataSourceMode, activeTab]);

  const visibleNavItems =
    snapshot.dataSourceMode === 'fastapi'
      ? NAV_ITEMS.filter((item) => item.id !== 'roadmap')
      : NAV_ITEMS;

  const activeNav = visibleNavItems.find((item) => item.id === activeTab) || visibleNavItems[0];

  const SidebarContent = (
    <Sidebar
      navItems={visibleNavItems}
      activeTab={activeTab}
      onSelectTab={setActiveTab}
      onCloseMobile={() => setMobileMenuOpen(false)}
      authUser={auth.authUser}
      streamConnected={streamConnected}
      darkMode={darkMode}
      onToggleDarkMode={() => setDarkMode((prev) => !prev)}
      isFastapiMode={snapshot.dataSourceMode === 'fastapi'}
      onResetDemo={actions.handleResetDemo}
      onOpenAccount={() => setAccountModalOpen(true)}
    />
  );

  if (!auth.authToken) {
    return (
      <LoginView
        darkMode={darkMode}
        onToggleDarkMode={() => setDarkMode((prev) => !prev)}
        authStatus={auth.authStatus}
        authUsername={auth.authUsername}
        onUsernameChange={auth.setAuthUsername}
        authPassword={auth.authPassword}
        onPasswordChange={auth.setAuthPassword}
        authConfirmPassword={auth.authConfirmPassword}
        onConfirmPasswordChange={auth.setAuthConfirmPassword}
        authTotpCode={auth.authTotpCode}
        onTotpCodeChange={auth.setAuthTotpCode}
        authBootstrapToken={auth.authBootstrapToken}
        onBootstrapTokenChange={auth.setAuthBootstrapToken}
        authSubmitting={auth.authSubmitting}
        authError={auth.authError}
        enrollmentState={auth.enrollmentState}
        onEnrollSetup={() => void auth.handleEnrollSetup()}
        onEnrollVerify={(code) => void auth.handleEnrollVerify(code)}
        onCompleteEnrollment={auth.handleCompleteEnrollment}
        onCancelEnrollment={auth.handleCancelEnrollment}
        onSubmit={auth.handleAuthSubmit}
        toast={toast}
      />
    );
  }

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      <aside className="hidden lg:block w-[252px] shrink-0 sticky top-0 h-screen">
        {SidebarContent}
      </aside>

      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="fixed inset-0 bg-black/50" onClick={() => setMobileMenuOpen(false)} />
          <div className="relative w-64 max-w-[80vw] h-full z-50">{SidebarContent}</div>
        </div>
      )}

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-20 h-14 px-4 sm:px-6 flex items-center justify-between gap-3 bg-white/95 dark:bg-slate-900/95 backdrop-blur border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 cursor-pointer"
              aria-label="Mở menu điều hướng"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-xs sm:text-sm truncate">
              <span className="text-slate-500 dark:text-slate-400 whitespace-nowrap">
                AppSec Sentinel
              </span>
              <span className="text-slate-400">/</span>
              <h1 className="font-display font-semibold text-slate-900 dark:text-slate-100 truncate">
                {activeNav.label}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {snapshot.fastapiConfigured ? (
              <button
                type="button"
                onClick={actions.handleToggleDataMode}
                disabled={actions.switchingMode}
                title="Chuyển đổi giữa dữ liệu FastAPI thật và chế độ Mô phỏng"
                className={`hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-semibold rounded-md border whitespace-nowrap cursor-pointer ${
                  snapshot.dataSourceMode === 'fastapi'
                    ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800'
                    : 'bg-amber-50 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-800'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    snapshot.dataSourceMode === 'fastapi' ? 'bg-emerald-500' : 'bg-amber-500'
                  }`}
                />
                {snapshot.dataSourceMode === 'fastapi' ? 'FASTAPI LIVE' : 'CHẾ ĐỘ MÔ PHỎNG'}
              </button>
            ) : (
              <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-semibold rounded-md border bg-amber-50 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-800 whitespace-nowrap">
                <span className="w-1.5 h-1.5 rounded-full bg-amber-500" />
                CHẾ ĐỘ MÔ PHỎNG
              </span>
            )}

            <button
              type="button"
              onClick={actions.handleExportCsv}
              className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Xuất CSV
            </button>
            <button
              type="button"
              disabled={snapshot.dataSourceMode === 'fastapi'}
              title={
                snapshot.dataSourceMode === 'fastapi'
                  ? 'Chuyển sang Chế độ Mô phỏng để chạy kịch bản mô phỏng nhanh'
                  : 'Chạy thử kịch bản tấn công mô phỏng'
              }
              onClick={() => {
                setActiveTab('overview');
                actions.handleSimulate('sqli');
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-700 text-white whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <Zap className="w-3.5 h-3.5" />
              Thử nghiệm tấn công
            </button>
            <button
              type="button"
              onClick={auth.handleLogout}
              title="Đăng xuất phiên quản trị"
              aria-label="Đăng xuất"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden xl:inline">Đăng xuất</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          {backendUnavailable.active && (
            <div
              role="alert"
              className="mb-4 px-4 py-3 rounded-lg border border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-950/70 text-red-800 dark:text-red-200 text-xs sm:text-sm font-medium"
            >
              Backend không khả dụng – dữ liệu hiển thị có thể đã cũ
              {lastSnapshotAt ? ` (cập nhật lần cuối lúc ${lastSnapshotAt})` : ''}
              {backendUnavailable.message ? ` · ${backendUnavailable.message}` : ''}
            </div>
          )}
          <Suspense
            fallback={
              <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
                Đang tải phân hệ...
              </div>
            }
          >
            {activeTab === 'overview' && (
              <OverviewPanel
                snapshot={snapshot}
                loading={loading}
                onSimulate={actions.handleSimulate}
                onIngestCustom={actions.handleIngestCustom}
                onEventAction={actions.handleEventAction}
                onNavigateTab={setActiveTab}
              />
            )}

            {activeTab === 'firewall' && (
              <FirewallPanel
                blockedIps={snapshot.blockedIps}
                whitelist={snapshot.whitelist}
                dataSourceMode={snapshot.dataSourceMode}
                onManualBlock={actions.handleManualBlock}
                onUnblock={actions.handleUnblock}
                onResync={actions.handleResyncFirewall}
                onAddWhitelist={actions.handleAddWhitelist}
                onRemoveWhitelist={actions.handleRemoveWhitelist}
              />
            )}

            {activeTab === 'fim' && (
              <FimVulnPanel
                fimFiles={snapshot.fimFiles}
                vulns={snapshot.vulns}
                dataSourceMode={snapshot.dataSourceMode}
                onRestoreFim={actions.handleRestoreFim}
                onSimulateFimTamper={() => actions.handleSimulate('fim_tamper')}
                onAddFimFile={actions.handleAddFimFile}
                onScanFim={actions.handleScanFim}
                onScanVulns={actions.handleScanVulns}
                onToggleVuln={actions.handleToggleVuln}
              />
            )}

            {activeTab === 'rules' && (
              <RulesPanel rules={snapshot.rules} onUpdateRule={actions.handleUpdateRule} />
            )}

            {activeTab === 'roadmap' && snapshot.dataSourceMode !== 'fastapi' && (
              <RoadmapBlueprintPanel
                roadmap={snapshot.roadmap}
                onToggleTask={actions.handleToggleRoadmapTask}
              />
            )}
          </Suspense>
        </main>
      </div>

      <AccountModal
        open={accountModalOpen}
        onClose={() => setAccountModalOpen(false)}
        authUser={auth.authUser}
        fastapiConfigured={snapshot.fastapiConfigured || auth.authStatus.fastapiConfigured}
        authFetch={authFetch}
        onToast={showToast}
      />

      {toast && (
        <div
          role="status"
          className={`fixed bottom-5 right-5 z-50 max-w-sm px-4 py-3 rounded-lg border text-xs font-medium shadow-lg ${
            toast.kind === 'error'
              ? 'bg-red-950 text-red-100 border-red-800'
              : 'bg-slate-900 text-slate-100 border-slate-700'
          }`}
        >
          {toast.message}
        </div>
      )}
    </div>
  );
}
