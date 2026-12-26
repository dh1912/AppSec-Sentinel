import { useCallback, useEffect, useState, type FormEvent } from 'react';

export interface AuthStatusResponse {
  setupRequired: boolean;
  bootstrapRequired: boolean;
  isProduction: boolean;
  fastapiConfigured: boolean;
}

export interface AuthStatusState extends AuthStatusResponse {
  checked: boolean;
}

export interface EnrollmentState {
  enrollmentToken: string;
  username: string;
  role: string;
  step: 'setup' | 'verify' | 'recovery';
  secret?: string;
  otpauthUri?: string;
  recoveryCodes?: string[];
  pendingToken?: string;
  submitting: boolean;
  error: string | null;
}

interface UseAuthOptions {
  onSessionCleared: () => void;
  onToast: (message: string, kind?: 'info' | 'error') => void;
}

export function useAuth({ onSessionCleared, onToast }: UseAuthOptions) {
  // Bearer token kept strictly in React state (RAM only)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [authUser, setAuthUser] = useState<{ username: string; role: string } | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatusState>({
    checked: false,
    setupRequired: false,
    bootstrapRequired: false,
    isProduction: false,
    fastapiConfigured: false,
  });
  const [authUsername, setAuthUsername] = useState('admin');
  const [authPassword, setAuthPassword] = useState('');
  const [authConfirmPassword, setAuthConfirmPassword] = useState('');
  const [authTotpCode, setAuthTotpCode] = useState('');
  const [authBootstrapToken, setAuthBootstrapToken] = useState('');
  const [authSubmitting, setAuthSubmitting] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [enrollmentState, setEnrollmentState] = useState<EnrollmentState | null>(null);

  const refreshAuthStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/status');
      const data = (await res.json()) as AuthStatusResponse;
      setAuthStatus({
        checked: true,
        setupRequired: Boolean(data.setupRequired),
        bootstrapRequired: Boolean(data.bootstrapRequired),
        isProduction: Boolean(data.isProduction),
        fastapiConfigured: Boolean(data.fastapiConfigured),
      });
    } catch {
      setAuthStatus((prev) => ({ ...prev, checked: true }));
    }
  }, []);

  useEffect(() => {
    refreshAuthStatus();
  }, [refreshAuthStatus]);

  const handleSessionExpired = useCallback(() => {
    setAuthToken(null);
    setAuthUser(null);
    setEnrollmentState(null);
    onSessionCleared();
    onToast('Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.', 'error');
    refreshAuthStatus();
  }, [onSessionCleared, onToast, refreshAuthStatus]);

  const handleEnrollSetup = useCallback(async (tokenOverride?: string) => {
    const enrollToken = tokenOverride || enrollmentState?.enrollmentToken;
    if (!enrollToken) return;
    setEnrollmentState((prev) => (prev ? { ...prev, submitting: true, error: null } : prev));
    try {
      const res = await fetch('/api/auth/2fa/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enrollmentToken: enrollToken }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        secret?: string;
        otpauthUri?: string;
        otpauth_uri?: string;
        verifyToken?: string;
        verify_token?: string;
        error?: string;
      };
      if (!res.ok || !data.secret) {
        setEnrollmentState((prev) =>
          prev ? { ...prev, submitting: false, error: data.error || 'Không thể khởi tạo 2FA.' } : prev,
        );
        return;
      }
      const nextVerifyToken = data.verifyToken || data.verify_token;
      setEnrollmentState((prev) =>
        prev
          ? {
              ...prev,
              enrollmentToken: nextVerifyToken || prev.enrollmentToken,
              step: 'verify',
              secret: data.secret,
              otpauthUri: data.otpauthUri || data.otpauth_uri || '',
              submitting: false,
              error: null,
            }
          : prev,
      );
    } catch {
      setEnrollmentState((prev) =>
        prev ? { ...prev, submitting: false, error: 'Không thể kết nối máy chủ xác thực.' } : prev,
      );
    }
  }, [enrollmentState?.enrollmentToken]);

  const handleEnrollVerify = useCallback(async (code: string) => {
    if (!enrollmentState?.enrollmentToken) return;
    const cleanCode = code.trim();
    if (!/^\d{6}$/.test(cleanCode)) {
      setEnrollmentState((prev) =>
        prev ? { ...prev, error: 'Mã TOTP phải gồm đúng 6 chữ số.' } : prev,
      );
      return;
    }
    setEnrollmentState((prev) => (prev ? { ...prev, submitting: true, error: null } : prev));
    try {
      const res = await fetch('/api/auth/2fa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentToken: enrollmentState.enrollmentToken,
          code: cleanCode,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        token?: string;
        username?: string;
        role?: string;
        recoveryCodes?: string[];
        recovery_codes?: string[];
        error?: string;
      };
      if (!res.ok) {
        setEnrollmentState((prev) =>
          prev ? { ...prev, submitting: false, error: data.error || 'Xác minh mã 2FA thất bại.' } : prev,
        );
        return;
      }
      const codes = data.recoveryCodes || data.recovery_codes || [];
      setEnrollmentState((prev) =>
        prev
          ? {
              ...prev,
              step: 'recovery',
              recoveryCodes: codes,
              pendingToken: data.token,
              username: data.username || prev.username,
              role: data.role || prev.role,
              submitting: false,
              error: null,
            }
          : prev,
      );
    } catch {
      setEnrollmentState((prev) =>
        prev ? { ...prev, submitting: false, error: 'Không thể kết nối máy chủ xác thực.' } : prev,
      );
    }
  }, [enrollmentState?.enrollmentToken]);

  const handleCompleteEnrollment = useCallback(() => {
    if (!enrollmentState) return;
    const { pendingToken, username, role } = enrollmentState;
    setEnrollmentState(null);
    if (pendingToken) {
      setAuthPassword('');
      setAuthConfirmPassword('');
      setAuthTotpCode('');
      setAuthBootstrapToken('');
      setAuthError(null);
      setAuthToken(pendingToken);
      setAuthUser({ username, role });
      setAuthStatus((prev) => ({ ...prev, setupRequired: false, bootstrapRequired: false }));
      onToast('Đã kích hoạt 2FA thành công.');
    } else {
      onToast('Đã kích hoạt 2FA. Vui lòng đăng nhập lại bằng mã TOTP.');
    }
  }, [enrollmentState, onToast]);

  const handleCancelEnrollment = useCallback(() => {
    setEnrollmentState(null);
    setAuthError(null);
  }, []);

  const handleAuthSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setAuthError(null);

    if (authStatus.setupRequired && authPassword !== authConfirmPassword) {
      setAuthError('Mật khẩu xác nhận không khớp.');
      return;
    }

    setAuthSubmitting(true);
    try {
      const endpoint = authStatus.setupRequired ? '/api/auth/setup' : '/api/auth/login';
      const payload = authStatus.setupRequired
        ? authStatus.bootstrapRequired
          ? { password: authPassword, bootstrapToken: authBootstrapToken }
          : { password: authPassword }
        : {
            username: authUsername.trim() || 'admin',
            password: authPassword,
            ...(authTotpCode.trim() ? { totpCode: authTotpCode.trim() } : {}),
          };
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as {
        ok?: boolean;
        token?: string;
        username?: string;
        role?: string;
        error?: string;
        enrollmentRequired?: boolean;
        enrollment_required?: boolean;
        enrollmentToken?: string;
        enrollment_token?: string;
      };
      const enrollToken = data.enrollmentToken || data.enrollment_token;
      if (res.status === 403 && (data.enrollmentRequired || data.enrollment_required) && enrollToken) {
        setAuthPassword('');
        setAuthTotpCode('');
        setAuthError(null);
        setEnrollmentState({
          enrollmentToken: enrollToken,
          username: data.username || authUsername.trim() || 'admin',
          role: data.role || 'viewer',
          step: 'setup',
          submitting: false,
          error: null,
        });
        void handleEnrollSetup(enrollToken);
        return;
      }
      if (!res.ok || !data.token) {
        setAuthError(data.error || 'Xác thực không thành công.');
        if (res.status === 409) {
          await refreshAuthStatus();
        }
        return;
      }
      setAuthPassword('');
      setAuthConfirmPassword('');
      setAuthTotpCode('');
      setAuthBootstrapToken('');
      setAuthError(null);
      setAuthToken(data.token);
      setAuthUser({
        username: data.username || (authStatus.setupRequired ? 'soc-admin' : authUsername.trim() || 'admin'),
        role: data.role || 'admin',
      });
      setAuthStatus((prev) => ({ ...prev, setupRequired: false, bootstrapRequired: false }));
    } catch {
      setAuthError('Không thể kết nối tới máy chủ xác thực.');
    } finally {
      setAuthSubmitting(false);
    }
  };

  const handleLogout = async () => {
    try {
      if (authToken) {
        await fetch('/api/auth/logout', {
          method: 'POST',
          headers: { Authorization: `Bearer ${authToken}` },
        });
      }
    } catch {
      // Clear local RAM token regardless of network failure
    } finally {
      setAuthToken(null);
      setAuthUser(null);
      setEnrollmentState(null);
      onSessionCleared();
      refreshAuthStatus();
    }
  };

  return {
    authToken,
    authUser,
    authStatus,
    authUsername,
    setAuthUsername,
    authPassword,
    setAuthPassword,
    authConfirmPassword,
    setAuthConfirmPassword,
    authTotpCode,
    setAuthTotpCode,
    authBootstrapToken,
    setAuthBootstrapToken,
    authSubmitting,
    authError,
    enrollmentState,
    handleEnrollSetup,
    handleEnrollVerify,
    handleCompleteEnrollment,
    handleCancelEnrollment,
    handleSessionExpired,
    handleAuthSubmit,
    handleLogout,
  };
}
