import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { KeyRound, ShieldCheck, Trash2, UserPlus, Users, X } from 'lucide-react';

interface ManagedUser {
  username: string;
  role: 'viewer' | 'analyst' | 'admin';
  totp_enabled?: boolean;
  totpEnabled?: boolean;
  disabled?: boolean;
}

interface AccountModalProps {
  open: boolean;
  onClose: () => void;
  authUser: { username: string; role: string } | null;
  fastapiConfigured: boolean;
  authFetch: (input: string, init?: RequestInit) => Promise<Response>;
  onToast: (message: string, kind?: 'info' | 'error') => void;
}

export function AccountModal({
  open,
  onClose,
  authUser,
  fastapiConfigured,
  authFetch,
  onToast,
}: AccountModalProps) {
  const isAdmin = authUser?.role === 'admin';
  const [tab, setTab] = useState<'account' | 'users'>('account');

  // Password change
  const [oldPassword, setOldPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwBusy, setPwBusy] = useState(false);

  // 2FA setup
  const [currentTotpForReset, setCurrentTotpForReset] = useState('');
  const [setupSecret, setSetupSecret] = useState('');
  const [setupOtpauthUri, setSetupOtpauthUri] = useState('');
  const [verifyCode, setVerifyCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [totpBusy, setTotpBusy] = useState(false);

  // Users management (admin only)
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [usersLoading, setUsersLoading] = useState(false);
  const [newUserName, setNewUserName] = useState('');
  const [newUserRole, setNewUserRole] = useState<'viewer' | 'analyst' | 'admin'>('analyst');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [resetTarget, setResetTarget] = useState<string | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const [modalError, setModalError] = useState<string | null>(null);

  const loadUsers = useCallback(async () => {
    if (!isAdmin || !fastapiConfigured) return;
    setUsersLoading(true);
    setModalError(null);
    try {
      const res = await authFetch('/api/users');
      const data = (await res.json().catch(() => ({}))) as ManagedUser[] | { users?: ManagedUser[]; error?: string };
      if (!res.ok) {
        setModalError((data as { error?: string }).error || 'Không thể tải danh sách người dùng.');
        return;
      }
      setUsers(Array.isArray(data) ? data : data.users || []);
    } catch {
      setModalError('Không thể kết nối máy chủ khi tải người dùng.');
    } finally {
      setUsersLoading(false);
    }
  }, [authFetch, fastapiConfigured, isAdmin]);

  useEffect(() => {
    if (open && tab === 'users' && isAdmin && fastapiConfigured) {
      void loadUsers();
    }
  }, [open, tab, isAdmin, fastapiConfigured, loadUsers]);

  if (!open) return null;

  const handlePasswordChange = async (e: FormEvent) => {
    e.preventDefault();
    setModalError(null);
    if (newPassword !== confirmPassword) {
      setModalError('Mật khẩu mới xác nhận không khớp.');
      return;
    }
    setPwBusy(true);
    try {
      const res = await authFetch('/api/auth/password', {
        method: 'POST',
        body: JSON.stringify({ oldPassword, newPassword }),
      });
      const data = (await res.json().catch(() => ({}))) as { ok?: boolean; error?: string };
      if (!res.ok) {
        setModalError(data.error || 'Đổi mật khẩu thất bại.');
        return;
      }
      setOldPassword('');
      setNewPassword('');
      setConfirmPassword('');
      onToast('Đã đổi mật khẩu tài khoản thành công.');
    } catch {
      setModalError('Lỗi kết nối khi đổi mật khẩu.');
    } finally {
      setPwBusy(false);
    }
  };

  const handleStart2faSetup = async () => {
    setModalError(null);
    setRecoveryCodes([]);
    setTotpBusy(true);
    try {
      const res = await authFetch('/api/auth/2fa/setup', {
        method: 'POST',
        body: JSON.stringify(currentTotpForReset.trim() ? { currentCode: currentTotpForReset.trim() } : {}),
      });
      const data = (await res.json().catch(() => ({}))) as {
        secret?: string;
        otpauthUri?: string;
        otpauth_uri?: string;
        error?: string;
      };
      if (!res.ok || !data.secret) {
        setModalError(data.error || 'Không thể khởi tạo 2FA.');
        return;
      }
      setSetupSecret(data.secret);
      setSetupOtpauthUri(data.otpauthUri || data.otpauth_uri || '');
      setCurrentTotpForReset('');
    } catch {
      setModalError('Lỗi kết nối khi khởi tạo 2FA.');
    } finally {
      setTotpBusy(false);
    }
  };

  const handleVerify2fa = async (e: FormEvent) => {
    e.preventDefault();
    setModalError(null);
    setTotpBusy(true);
    try {
      const res = await authFetch('/api/auth/2fa/verify', {
        method: 'POST',
        body: JSON.stringify({ code: verifyCode.trim() }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        recoveryCodes?: string[];
        recovery_codes?: string[];
        error?: string;
      };
      if (!res.ok) {
        setModalError(data.error || 'Xác minh 2FA thất bại.');
        return;
      }
      setRecoveryCodes(data.recoveryCodes || data.recovery_codes || []);
      setSetupSecret('');
      setSetupOtpauthUri('');
      setVerifyCode('');
      onToast('Đã kích hoạt / cập nhật 2FA thành công.');
    } catch {
      setModalError('Lỗi kết nối khi xác minh 2FA.');
    } finally {
      setTotpBusy(false);
    }
  };

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    setModalError(null);
    try {
      const res = await authFetch('/api/users', {
        method: 'POST',
        body: JSON.stringify({ username: newUserName.trim(), role: newUserRole, password: newUserPassword }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setModalError(data.error || 'Không thể tạo người dùng.');
        return;
      }
      setNewUserName('');
      setNewUserPassword('');
      onToast('Đã tạo người dùng mới.');
      await loadUsers();
    } catch {
      setModalError('Lỗi kết nối khi tạo người dùng.');
    }
  };

  const handleRoleChange = async (username: string, role: 'viewer' | 'analyst' | 'admin') => {
    setModalError(null);
    try {
      const res = await authFetch(`/api/users/${encodeURIComponent(username)}`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setModalError(data.error || 'Không thể cập nhật vai trò.');
        return;
      }
      onToast(`Đã cập nhật vai trò cho ${username}.`);
      await loadUsers();
    } catch {
      setModalError('Lỗi kết nối khi cập nhật vai trò.');
    }
  };

  const handleResetUserPassword = async (e: FormEvent) => {
    e.preventDefault();
    if (!resetTarget) return;
    setModalError(null);
    try {
      const res = await authFetch(`/api/users/${encodeURIComponent(resetTarget)}/password`, {
        method: 'POST',
        body: JSON.stringify({ password: resetPassword }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setModalError(data.error || 'Không thể đặt lại mật khẩu.');
        return;
      }
      onToast(`Đã đặt lại mật khẩu cho ${resetTarget}.`);
      setResetTarget(null);
      setResetPassword('');
    } catch {
      setModalError('Lỗi kết nối khi đặt lại mật khẩu.');
    }
  };

  const handleDeleteUser = async (username: string) => {
    setModalError(null);
    try {
      const res = await authFetch(`/api/users/${encodeURIComponent(username)}`, { method: 'DELETE' });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setModalError(data.error || 'Không thể xóa người dùng.');
        return;
      }
      onToast(`Đã xóa người dùng ${username}.`);
      await loadUsers();
    } catch {
      setModalError('Lỗi kết nối khi xóa người dùng.');
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs">
      <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xl">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
              Tài khoản &amp; Bảo mật ({authUser?.username} · {authUser?.role})
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Đóng cửa sổ"
            className="p-1.5 rounded-md text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex gap-2 px-5 pt-4 border-b border-slate-200 dark:border-slate-800">
          <button
            type="button"
            onClick={() => {
              setTab('account');
              setModalError(null);
            }}
            className={`pb-2.5 px-2 text-xs font-semibold border-b-2 cursor-pointer ${
              tab === 'account'
                ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
            }`}
          >
            Tài khoản &amp; 2FA
          </button>
          {isAdmin && (
            <button
              type="button"
              onClick={() => {
                setTab('users');
                setModalError(null);
              }}
              className={`pb-2.5 px-2 inline-flex items-center gap-1.5 text-xs font-semibold border-b-2 cursor-pointer ${
                tab === 'users'
                  ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                  : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              <Users className="w-3.5 h-3.5" />
              Người dùng
            </button>
          )}
        </div>

        <div className="p-5 space-y-5 text-xs">
          {!fastapiConfigured && (
            <div className="p-3 rounded-md bg-amber-50 dark:bg-amber-950/50 border border-amber-200 dark:border-amber-800 text-amber-800 dark:text-amber-200">
              Đang ở Chế độ Mô phỏng (chưa cấu hình FASTAPI_BACKEND_URL). Quản lý mật khẩu, TOTP và người dùng yêu cầu backend FastAPI.
            </div>
          )}

          {modalError && (
            <div className="p-2.5 rounded-md bg-red-50 dark:bg-red-950/60 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300">
              {modalError}
            </div>
          )}

          {tab === 'account' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              <form onSubmit={handlePasswordChange} className="space-y-3 p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
                <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-slate-100">
                  <KeyRound className="w-4 h-4 text-blue-500" />
                  Đổi mật khẩu
                </div>
                <input
                  type="password"
                  value={oldPassword}
                  onChange={(e) => setOldPassword(e.target.value)}
                  placeholder="Mật khẩu hiện tại"
                  required
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
                <input
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Mật khẩu mới (10–128 ký tự)"
                  minLength={10}
                  maxLength={128}
                  required
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Xác nhận mật khẩu mới"
                  minLength={10}
                  maxLength={128}
                  required
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
                <button
                  type="submit"
                  disabled={!fastapiConfigured || pwBusy}
                  className="w-full py-2 rounded-md font-semibold bg-blue-600 hover:bg-blue-700 text-white cursor-pointer disabled:opacity-50"
                >
                  {pwBusy ? 'Đang cập nhật...' : 'Cập nhật mật khẩu'}
                </button>
              </form>

              <div className="space-y-3 p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
                <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-slate-100">
                  <ShieldCheck className="w-4 h-4 text-emerald-500" />
                  Xác thực 2 bước (TOTP)
                </div>
                <input
                  type="text"
                  inputMode="numeric"
                  value={currentTotpForReset}
                  onChange={(e) => setCurrentTotpForReset(e.target.value)}
                  placeholder="Mã 2FA hiện tại (chỉ cần nếu muốn đặt lại)"
                  maxLength={16}
                  className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
                <button
                  type="button"
                  onClick={handleStart2faSetup}
                  disabled={!fastapiConfigured || totpBusy}
                  className="w-full py-2 rounded-md font-semibold border border-blue-600 text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/40 cursor-pointer disabled:opacity-50"
                >
                  {totpBusy ? 'Đang khởi tạo...' : 'Khởi tạo / Đặt lại 2FA'}
                </button>

                {setupSecret && (
                  <form onSubmit={handleVerify2fa} className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
                    <div className="text-[11px] text-slate-500">Khóa bí mật:</div>
                    <code className="block break-all font-mono font-semibold text-slate-900 dark:text-slate-100 select-all">
                      {setupSecret}
                    </code>
                    {setupOtpauthUri && (
                      <code className="block break-all text-[10px] font-mono text-slate-500 select-all">
                        {setupOtpauthUri}
                      </code>
                    )}
                    <input
                      type="text"
                      inputMode="numeric"
                      value={verifyCode}
                      onChange={(e) => setVerifyCode(e.target.value)}
                      placeholder="Nhập 6 chữ số xác minh"
                      maxLength={6}
                      required
                      className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                    <button
                      type="submit"
                      disabled={totpBusy}
                      className="w-full py-2 rounded-md font-semibold bg-emerald-600 hover:bg-emerald-700 text-white cursor-pointer disabled:opacity-50"
                    >
                      Xác minh mã TOTP
                    </button>
                  </form>
                )}

                {recoveryCodes.length > 0 && (
                  <div className="space-y-1.5 pt-2 border-t border-slate-200 dark:border-slate-800">
                    <div className="font-semibold text-emerald-700 dark:text-emerald-300">
                      Mã khôi phục (chỉ hiển thị một lần):
                    </div>
                    <div className="grid grid-cols-2 gap-1.5">
                      {recoveryCodes.map((code) => (
                        <code key={code} className="font-mono text-[11px] select-all">
                          {code}
                        </code>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'users' && isAdmin && (
            <div className="space-y-4">
              <form onSubmit={handleCreateUser} className="grid grid-cols-1 sm:grid-cols-4 gap-2 p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
                <input
                  type="text"
                  value={newUserName}
                  onChange={(e) => setNewUserName(e.target.value)}
                  placeholder="Tên đăng nhập"
                  required
                  className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
                <select
                  value={newUserRole}
                  onChange={(e) => setNewUserRole(e.target.value as 'viewer' | 'analyst' | 'admin')}
                  className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="viewer">viewer</option>
                  <option value="analyst">analyst</option>
                  <option value="admin">admin</option>
                </select>
                <input
                  type="password"
                  value={newUserPassword}
                  onChange={(e) => setNewUserPassword(e.target.value)}
                  placeholder="Mật khẩu (>=10 ký tự)"
                  minLength={10}
                  maxLength={128}
                  required
                  className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
                <button
                  type="submit"
                  disabled={!fastapiConfigured}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                >
                  <UserPlus className="w-3.5 h-3.5" />
                  Tạo
                </button>
              </form>

              {resetTarget && (
                <form onSubmit={handleResetUserPassword} className="flex flex-wrap items-center gap-2 p-3 rounded-lg border border-blue-200 dark:border-blue-800 bg-blue-50/60 dark:bg-blue-950/30">
                  <span className="font-semibold">Đặt lại mật khẩu cho {resetTarget}:</span>
                  <input
                    type="password"
                    value={resetPassword}
                    onChange={(e) => setResetPassword(e.target.value)}
                    placeholder="Mật khẩu mới (>=10 ký tự)"
                    minLength={10}
                    maxLength={128}
                    required
                    className="flex-1 min-w-[160px] px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                  <button type="submit" className="px-3 py-1.5 rounded-md bg-blue-600 text-white font-semibold cursor-pointer">
                    Lưu
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setResetTarget(null);
                      setResetPassword('');
                    }}
                    className="px-2.5 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 cursor-pointer"
                  >
                    Hủy
                  </button>
                </form>
              )}

              <div className="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <table className="w-full text-left border-collapse">
                  <thead className="bg-slate-100 dark:bg-slate-800/60 text-slate-600 dark:text-slate-300">
                    <tr>
                      <th className="px-3 py-2 font-semibold">Người dùng</th>
                      <th className="px-3 py-2 font-semibold">Vai trò</th>
                      <th className="px-3 py-2 font-semibold">2FA</th>
                      <th className="px-3 py-2 font-semibold text-right">Thao tác</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {usersLoading ? (
                      <tr>
                        <td colSpan={4} className="px-3 py-4 text-center text-slate-500">
                          Đang tải...
                        </td>
                      </tr>
                    ) : users.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="px-3 py-4 text-center text-slate-500">
                          Không có người dùng nào.
                        </td>
                      </tr>
                    ) : (
                      users.map((u) => {
                        const has2fa = Boolean(u.totp_enabled ?? u.totpEnabled);
                        return (
                          <tr key={u.username}>
                            <td className="px-3 py-2 font-medium">{u.username}</td>
                            <td className="px-3 py-2">
                              <select
                                value={u.role}
                                onChange={(e) =>
                                  void handleRoleChange(u.username, e.target.value as 'viewer' | 'analyst' | 'admin')
                                }
                                className="px-2 py-1 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                              >
                                <option value="viewer">viewer</option>
                                <option value="analyst">analyst</option>
                                <option value="admin">admin</option>
                              </select>
                            </td>
                            <td className="px-3 py-2">{has2fa ? 'Đã bật' : 'Chưa bật'}</td>
                            <td className="px-3 py-2 text-right space-x-2">
                              <button
                                type="button"
                                onClick={() => {
                                  setResetTarget(u.username);
                                  setResetPassword('');
                                }}
                                className="px-2 py-1 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                              >
                                Đặt mật khẩu
                              </button>
                              <button
                                type="button"
                                onClick={() => void handleDeleteUser(u.username)}
                                aria-label={`Xóa ${u.username}`}
                                className="inline-flex items-center p-1 rounded text-red-600 hover:bg-red-50 dark:hover:bg-red-950/50 cursor-pointer"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
