import { Moon, RotateCcw, Shield, ShieldCheck, Sun, X, type LucideIcon } from 'lucide-react';

export interface NavItem<T extends string = string> {
  id: T;
  label: string;
  icon: LucideIcon;
}

interface SidebarProps<T extends string> {
  navItems: Array<NavItem<T>>;
  activeTab: T;
  onSelectTab: (tab: T) => void;
  onCloseMobile: () => void;
  authUser: { username: string; role: string } | null;
  streamConnected: boolean;
  darkMode: boolean;
  onToggleDarkMode: () => void;
  isFastapiMode: boolean;
  onResetDemo: () => void;
  onOpenAccount: () => void;
}

export function Sidebar<T extends string>({
  navItems,
  activeTab,
  onSelectTab,
  onCloseMobile,
  authUser,
  streamConnected,
  darkMode,
  onToggleDarkMode,
  isFastapiMode,
  onResetDemo,
  onOpenAccount,
}: SidebarProps<T>) {
  return (
    <div className="h-full flex flex-col justify-between p-4 bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800">
      <div className="space-y-6">
        <div className="px-2 pt-1 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Shield className="w-5 h-5 text-blue-600 dark:text-blue-500 shrink-0" />
            <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              AppSec Sentinel
            </span>
          </div>
          <button
            type="button"
            onClick={onCloseMobile}
            className="lg:hidden p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
            aria-label="Đóng menu"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = item.id === activeTab;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectTab(item.id);
                  onCloseMobile();
                }}
                className={`w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-950/60 text-blue-700 dark:text-blue-400'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="space-y-3 pt-4 border-t border-slate-200 dark:border-slate-800 text-xs">
        {authUser && (
          <div className="space-y-2">
            <div className="px-2 text-[11px] text-slate-500 dark:text-slate-400 truncate">
              Tài khoản:{' '}
              <span className="font-medium text-slate-700 dark:text-slate-200">
                {authUser.username}
              </span>{' '}
              ({authUser.role})
            </div>
            <button
              type="button"
              onClick={() => {
                onOpenAccount();
                onCloseMobile();
              }}
              className="w-full inline-flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
            >
              <ShieldCheck className="w-3.5 h-3.5 text-blue-500" />
              <span>Tài khoản &amp; 2FA</span>
            </button>
          </div>
        )}
        <div className="px-2 flex items-center gap-2 text-slate-600 dark:text-slate-400">
          <span
            className={`w-2 h-2 rounded-full shrink-0 ${
              streamConnected ? 'bg-emerald-500' : 'bg-amber-500'
            }`}
          />
          <span className="truncate">
            {streamConnected ? 'Luồng cảnh báo trực tiếp' : 'Đang kết nối lại luồng'}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onToggleDarkMode}
            className="flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
          >
            {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            <span>{darkMode ? 'Giao diện sáng' : 'Giao diện tối'}</span>
          </button>
          <button
            type="button"
            onClick={onResetDemo}
            disabled={isFastapiMode}
            title={
              isFastapiMode ? 'Chỉ áp dụng cho Chế độ Mô phỏng' : 'Khôi phục dữ liệu mẫu'
            }
            aria-label="Khôi phục dữ liệu mẫu"
            className="p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
}
