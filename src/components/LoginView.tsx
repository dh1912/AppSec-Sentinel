import { useState, type FormEvent } from 'react';
import { CheckCircle2, KeyRound, Lock, Moon, Shield, ShieldCheck, Sun } from 'lucide-react';
import type { AuthStatusState, EnrollmentState } from '../hooks/useAuth';

interface LoginViewProps {
  darkMode: boolean;
  onToggleDarkMode: () => void;
  authStatus: AuthStatusState;
  authUsername: string;
  onUsernameChange: (value: string) => void;
  authPassword: string;
  onPasswordChange: (value: string) => void;
  authConfirmPassword: string;
  onConfirmPasswordChange: (value: string) => void;
  authTotpCode: string;
  onTotpCodeChange: (value: string) => void;
  authBootstrapToken: string;
  onBootstrapTokenChange: (value: string) => void;
  authSubmitting: boolean;
  authError: string | null;
  enrollmentState: EnrollmentState | null;
  onEnrollSetup: () => void;
  onEnrollVerify: (code: string) => void;
  onCompleteEnrollment: () => void;
  onCancelEnrollment: () => void;
  onSubmit: (e: FormEvent) => void;
  toast: { kind: 'info' | 'error'; message: string } | null;
}

export function LoginView({
  darkMode,
  onToggleDarkMode,
  authStatus,
  authUsername,
  onUsernameChange,
  authPassword,
  onPasswordChange,
  authConfirmPassword,
  onConfirmPasswordChange,
  authTotpCode,
  onTotpCodeChange,
  authBootstrapToken,
  onBootstrapTokenChange,
  authSubmitting,
  authError,
  enrollmentState,
  onEnrollSetup,
  onEnrollVerify,
  onCompleteEnrollment,
  onCancelEnrollment,
  onSubmit,
  toast,
}: LoginViewProps) {
  const [verifyCode, setVerifyCode] = useState('');

  const handleVerifySubmit = (e: FormEvent) => {
    e.preventDefault();
    onEnrollVerify(verifyCode);
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 p-4">
      <div className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 shadow-sm space-y-5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Shield className="w-6 h-6 text-blue-600 dark:text-blue-500 shrink-0" />
            <div>
              <h1 className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100">
                AppSec Sentinel
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Bảng điều khiển An ninh Ứng dụng &amp; WAF
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onToggleDarkMode}
            aria-label="Chuyển giao diện sáng tối"
            className="p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
          >
            {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </div>

        {enrollmentState ? (
          <div className="space-y-4">
            <div className="p-3.5 rounded-lg bg-blue-50 dark:bg-blue-950/40 border border-blue-200 dark:border-blue-800 space-y-1">
              <div className="flex items-center gap-2 text-xs font-semibold text-blue-800 dark:text-blue-200">
                <ShieldCheck className="w-4 h-4 shrink-0" />
                <span>Kích hoạt xác thực 2 bước (2FA) bắt buộc</span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                Tài khoản <span className="font-semibold">{enrollmentState.username}</span> cần thiết lập TOTP trước khi truy cập bảng điều khiển.
              </p>
            </div>

            {enrollmentState.step === 'setup' && (
              <div className="space-y-3">
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {enrollmentState.submitting
                    ? 'Đang khởi tạo khóa bí mật TOTP...'
                    : 'Nhấn nút bên dưới để tạo khóa bí mật TOTP mới.'}
                </p>
                {enrollmentState.error && (
                  <div className="p-2.5 rounded-md bg-red-50 dark:bg-red-950/60 border border-red-200 dark:border-red-800 text-xs text-red-700 dark:text-red-300">
                    {enrollmentState.error}
                  </div>
                )}
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={onEnrollSetup}
                    disabled={enrollmentState.submitting}
                    className="flex-1 px-4 py-2 text-xs font-semibold rounded-md bg-blue-600 hover:bg-blue-700 text-white cursor-pointer disabled:opacity-50"
                  >
                    Tạo khóa 2FA
                  </button>
                  <button
                    type="button"
                    onClick={onCancelEnrollment}
                    className="px-3 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    Hủy
                  </button>
                </div>
              </div>
            )}

            {enrollmentState.step === 'verify' && (
              <form onSubmit={handleVerifySubmit} className="space-y-4">
                <div className="space-y-2 p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <p className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
                    Khóa bí mật TOTP (nhập thủ công vào ứng dụng Authenticator):
                  </p>
                  <code className="block break-all text-xs font-mono font-semibold text-slate-900 dark:text-slate-100 select-all">
                    {enrollmentState.secret}
                  </code>
                  {enrollmentState.otpauthUri && (
                    <>
                      <p className="text-[11px] font-medium text-slate-600 dark:text-slate-400 pt-1">
                        URI otpauth:
                      </p>
                      <code className="block break-all text-[11px] font-mono text-slate-700 dark:text-slate-300 select-all">
                        {enrollmentState.otpauthUri}
                      </code>
                    </>
                  )}
                </div>

                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Mã xác minh 6 chữ số từ ứng dụng Authenticator
                  </label>
                  <input
                    type="text"
                    inputMode="numeric"
                    value={verifyCode}
                    onChange={(e) => setVerifyCode(e.target.value)}
                    placeholder="123456"
                    maxLength={6}
                    required
                    className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                </div>

                {enrollmentState.error && (
                  <div className="p-2.5 rounded-md bg-red-50 dark:bg-red-950/60 border border-red-200 dark:border-red-800 text-xs text-red-700 dark:text-red-300">
                    {enrollmentState.error}
                  </div>
                )}

                <div className="flex items-center gap-2">
                  <button
                    type="submit"
                    disabled={enrollmentState.submitting}
                    className="flex-1 px-4 py-2 text-xs font-semibold rounded-md bg-blue-600 hover:bg-blue-700 text-white cursor-pointer disabled:opacity-50"
                  >
                    {enrollmentState.submitting ? 'Đang xác minh...' : 'Xác minh & Kích hoạt 2FA'}
                  </button>
                  <button
                    type="button"
                    onClick={onCancelEnrollment}
                    className="px-3 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    Quay lại
                  </button>
                </div>
              </form>
            )}

            {enrollmentState.step === 'recovery' && (
              <div className="space-y-4">
                <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>Đã kích hoạt 2FA! Lưu lại các mã khôi phục bên dưới (chỉ hiển thị một lần).</span>
                </div>
                <div className="grid grid-cols-2 gap-2 p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  {(enrollmentState.recoveryCodes || []).map((code) => (
                    <code key={code} className="text-xs font-mono text-slate-900 dark:text-slate-100 select-all">
                      {code}
                    </code>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={onCompleteEnrollment}
                  className="w-full px-4 py-2.5 text-xs font-semibold rounded-md bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
                >
                  Tiếp tục vào bảng điều khiển
                </button>
              </div>
            )}
          </div>
        ) : !authStatus.checked ? (
          <div className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">
            Đang kiểm tra cấu hình xác thực máy chủ...
          </div>
        ) : (
          <form onSubmit={onSubmit} className="space-y-4">
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                {authStatus.setupRequired ? (
                  <>
                    <KeyRound className="w-4 h-4 text-blue-500 shrink-0" />
                    <span>Thiết lập mật khẩu quản trị lần đầu</span>
                  </>
                ) : (
                  <>
                    <Lock className="w-4 h-4 text-blue-500 shrink-0" />
                    <span>Đăng nhập Quản trị SOC</span>
                  </>
                )}
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                {authStatus.setupRequired
                  ? authStatus.bootstrapRequired
                    ? `Môi trường Production yêu cầu mã Bootstrap (SOC_BOOTSTRAP_TOKEN hoặc mã một lần in trong log máy chủ) cùng mật khẩu mạnh từ 10 ký tự trở lên.`
                    : `Chưa có mật khẩu quản trị trên máy chủ. Đặt mật khẩu mạnh từ ${authStatus.isProduction ? 10 : 6} ký tự trở lên để khóa toàn bộ API, SSE và thao tác cấu hình.`
                  : 'Nhập mật khẩu quản trị để nhận Bearer token phiên làm việc (chỉ lưu trong bộ nhớ RAM trình duyệt).'}
              </p>
            </div>

            {authStatus.setupRequired && authStatus.bootstrapRequired && (
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Mã Bootstrap (Production)
                </label>
                <input
                  type="password"
                  value={authBootstrapToken}
                  onChange={(e) => onBootstrapTokenChange(e.target.value)}
                  placeholder="Nhập SOC_BOOTSTRAP_TOKEN hoặc mã từ log khởi động..."
                  autoComplete="off"
                  required
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
            )}

            {!authStatus.setupRequired && (
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Tên đăng nhập
                </label>
                <input
                  type="text"
                  value={authUsername}
                  onChange={(e) => onUsernameChange(e.target.value)}
                  placeholder="admin"
                  autoComplete="username"
                  maxLength={64}
                  required
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
            )}

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Mật khẩu quản trị
              </label>
              <input
                type="password"
                value={authPassword}
                onChange={(e) => onPasswordChange(e.target.value)}
                placeholder={`Nhập tối thiểu ${authStatus.setupRequired && authStatus.isProduction ? 10 : 6} ký tự...`}
                autoComplete={authStatus.setupRequired ? 'new-password' : 'current-password'}
                minLength={authStatus.setupRequired && authStatus.isProduction ? 10 : 6}
                maxLength={128}
                required
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
              />
            </div>

            {!authStatus.setupRequired && (
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Mã 2FA / Mã khôi phục (tùy chọn nếu đã bật TOTP)
                </label>
                <input
                  type="text"
                  value={authTotpCode}
                  onChange={(e) => onTotpCodeChange(e.target.value)}
                  placeholder="6 chữ số TOTP hoặc XXXX-XXXX-XXXX..."
                  autoComplete="one-time-code"
                  maxLength={32}
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
            )}

            {authStatus.setupRequired && (
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Xác nhận mật khẩu
                </label>
                <input
                  type="password"
                  value={authConfirmPassword}
                  onChange={(e) => onConfirmPasswordChange(e.target.value)}
                  placeholder="Nhập lại mật khẩu..."
                  autoComplete="new-password"
                  minLength={authStatus.isProduction ? 10 : 6}
                  maxLength={128}
                  required
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
            )}

            {authError && (
              <div className="p-2.5 rounded-md bg-red-50 dark:bg-red-950/60 border border-red-200 dark:border-red-800 text-xs text-red-700 dark:text-red-300">
                {authError}
              </div>
            )}

            <button
              type="submit"
              disabled={authSubmitting}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-md bg-blue-600 hover:bg-blue-700 text-white transition-colors cursor-pointer disabled:opacity-50"
            >
              <Lock className="w-3.5 h-3.5" />
              {authSubmitting
                ? 'Đang xác thực...'
                : authStatus.setupRequired
                  ? 'Lưu mật khẩu & Mở bảng điều khiển'
                  : 'Đăng nhập SOC'}
            </button>
          </form>
        )}
      </div>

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
