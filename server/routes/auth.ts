import crypto from 'node:crypto';
import type { Request, Response } from 'express';
import type { RouteContext } from './types.ts';
import {
  ENV_ADMIN_PASSWORD,
  FASTAPI_BACKEND_URL,
  INSECURE_PASSWORDS,
  IS_PRODUCTION,
  clearBootstrapToken,
  isTrustedProxyIp,
  loadClaimedAdminCredential,
  normalizeRemoteIp,
  resolveTrustedIp,
  saveClaimedAdminCredential,
  verifyBootstrapToken,
  verifyDevBootstrapToken,
  verifyPasswordConstantTime,
} from '../config.ts';
import {
  type RbacRole,
  VALID_RBAC_ROLES,
  asyncHandler,
  checkRateLimit,
  issueBearerToken,
  requireAuth,
  tryRevokeToken,
} from '../rbac.ts';

interface AuthenticatedRequest extends Request {
  authPayload?: { sub: string; role: RbacRole; jti: string; exp: number };
}

export function registerAuthRoutes(ctx: RouteContext): void {
  const { app } = ctx;
  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', service: 'appsec-sentinel' });
  });

  app.get('/api/auth/status', (_req: Request, res: Response) => {
    const stored = loadClaimedAdminCredential();
    const setupAllowed = !(IS_PRODUCTION && Boolean(FASTAPI_BACKEND_URL));
    const setupRequired = setupAllowed && !ENV_ADMIN_PASSWORD && stored === null;
    res.json({
      setupRequired,
      bootstrapRequired: setupRequired && IS_PRODUCTION,
      isProduction: IS_PRODUCTION,
      fastapiConfigured: Boolean(FASTAPI_BACKEND_URL),
    });
  });

  app.post('/api/auth/setup', asyncHandler(async (req: Request, res: Response) => {
    const clientIp = resolveTrustedIp(req);
    if (!checkRateLimit(`auth:${clientIp}`, 10)) {
      res.status(429).json({ error: 'Quá nhiều lần thử xác thực. Vui lòng đợi 1 phút.' });
      return;
    }
    const setupBlockedByPolicy = Boolean(ENV_ADMIN_PASSWORD) || (IS_PRODUCTION && Boolean(FASTAPI_BACKEND_URL));
    if (setupBlockedByPolicy) {
      res.status(403).json({ error: 'Mật khẩu quản trị đã được cấu hình qua môi trường máy chủ.' });
      return;
    }
    if (loadClaimedAdminCredential() !== null) {
      res.status(409).json({ error: 'Mật khẩu quản trị ban đầu đã được thiết lập trước đó.' });
      return;
    }
    const { password, bootstrapToken } = req.body as { password?: string; bootstrapToken?: string };
    const cleanBootstrap = typeof bootstrapToken === 'string' ? bootstrapToken.trim() : '';
    if (IS_PRODUCTION) {
      if (!verifyBootstrapToken(cleanBootstrap)) {
        res.status(403).json({
          error:
            'Mã Bootstrap không hợp lệ hoặc bị thiếu. Trong môi trường production cần SOC_BOOTSTRAP_TOKEN hoặc mã khởi tạo một lần từ log máy chủ.',
        });
        return;
      }
    } else {
      const peerIp = normalizeRemoteIp(req.socket.remoteAddress);
      const isLoopback =
        (clientIp === '127.0.0.1' || clientIp === '::1') &&
        (peerIp === '127.0.0.1' || peerIp === '::1');
      if (!isLoopback && !verifyDevBootstrapToken(cleanBootstrap)) {
        res.status(403).json({
          error:
            'Trong môi trường development, thiết lập ban đầu chỉ cho phép từ localhost hoặc kèm SOC_BOOTSTRAP_TOKEN.',
        });
        return;
      }
    }
    const minLen = IS_PRODUCTION ? 10 : 6;
    const cleanPass = typeof password === 'string' ? password.trim() : '';
    if (cleanPass.length < minLen || cleanPass.length > 128 || INSECURE_PASSWORDS.has(cleanPass.toLowerCase())) {
      res.status(400).json({
        error: `Mật khẩu phải từ ${minLen}–128 ký tự và không dùng mật khẩu yếu mặc định.`,
      });
      return;
    }
    await saveClaimedAdminCredential(cleanPass);
    clearBootstrapToken();
    const token = issueBearerToken('soc-admin', 'admin');
    res.json({ ok: true, token, username: 'soc-admin', role: 'admin' });
  }));

  app.post('/api/auth/login', asyncHandler(async (req: Request, res: Response) => {
    const clientIp = resolveTrustedIp(req);
    if (!checkRateLimit(`auth:${clientIp}`, 10)) {
      res.status(429).json({ error: 'Quá nhiều lần thử đăng nhập. Vui lòng đợi 1 phút.' });
      return;
    }
    const { username, password, totpCode, totp_code } = req.body as {
      username?: string;
      password?: string;
      totpCode?: string;
      totp_code?: string;
    };
    const cleanPass = typeof password === 'string' ? password.trim() : '';
    const cleanUser =
      typeof username === 'string' && username.trim() ? username.trim() : 'admin';
    const cleanTotp =
      typeof totpCode === 'string'
        ? totpCode.trim()
        : typeof totp_code === 'string'
          ? totp_code.trim()
          : '';
    const isBuiltinAdmin = cleanUser === 'admin' || cleanUser === 'soc-admin';
    const stored = loadClaimedAdminCredential();

    if (FASTAPI_BACKEND_URL) {
      if (!cleanPass) {
        res.status(401).json({ error: 'Tên đăng nhập hoặc mật khẩu không chính xác.' });
        return;
      }
      try {
        const resp = await fetch(`${FASTAPI_BACKEND_URL}/api/v1/auth/login`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Forwarded-For': clientIp,
            'X-Real-IP': clientIp,
          },
          body: JSON.stringify({
            username: cleanUser,
            password: cleanPass,
            totp_code: cleanTotp || null,
          }),
        });
        const data = (await resp.json().catch(() => ({}))) as {
          ok?: boolean;
          username?: string;
          role?: string;
          detail?: string;
          error?: string;
          enrollment_required?: boolean;
          enrollment_token?: string;
        };
        if (!resp.ok) {
          if (data.enrollment_required && data.enrollment_token) {
            res.status(resp.status).json({
              error: data.detail || data.error || 'Yêu cầu kích hoạt 2FA trước khi đăng nhập.',
              enrollmentRequired: true,
              enrollment_required: true,
              enrollmentToken: data.enrollment_token,
              enrollment_token: data.enrollment_token,
              username: data.username || cleanUser,
              role: data.role,
            });
            return;
          }
          res.status(resp.status).json({ error: data.detail || data.error || 'Xác thực không thành công.' });
          return;
        }
        const resolvedRole = data.role as RbacRole;
        if (!resolvedRole || !VALID_RBAC_ROLES.has(resolvedRole)) {
          res.status(502).json({ error: 'Máy chủ backend trả về vai trò không hợp lệ.' });
          return;
        }
        const resolvedUser = data.username || cleanUser;
        const token = issueBearerToken(resolvedUser, resolvedRole);
        res.json({ ok: true, token, username: resolvedUser, role: resolvedRole });
        return;
      } catch {
        res.status(502).json({ error: 'Không kết nối được máy chủ xác thực FastAPI.' });
        return;
      }
    }

    if (!ENV_ADMIN_PASSWORD && !stored) {
      res.status(409).json({ error: 'Chưa thiết lập mật khẩu quản trị lần đầu.' });
      return;
    }
    if (!isBuiltinAdmin || !cleanPass || !(await verifyPasswordConstantTime(cleanPass, ENV_ADMIN_PASSWORD, stored))) {
      res.status(401).json({ error: 'Tên đăng nhập hoặc mật khẩu không chính xác.' });
      return;
    }
    const token = issueBearerToken('soc-admin', 'admin');
    res.json({ ok: true, token, username: 'soc-admin', role: 'admin' });
  }));

  type AuthenticatedRequest = Request & {
    authPayload?: { sub: string; role: RbacRole; exp: number; jti: string };
  };

  app.post('/api/auth/logout', requireAuth, (req: Request, res: Response) => {
    const authPayload = (req as AuthenticatedRequest).authPayload;
    if (authPayload) {
      if (!tryRevokeToken(authPayload.jti, authPayload.exp)) {
        res.status(503).json({ error: 'Kho thu hồi token đã đầy; không thể hoàn tất thu hồi phiên (fail-closed).' });
        return;
      }
    }
    res.json({ ok: true });
  });


  const resolveEnrollmentOrSession = async (
    req: Request,
    res: Response,
  ): Promise<{ mode: 'bff'; actingUser: { sub: string; role: RbacRole; clientIp: string } } | { mode: 'enrollment'; token: string } | null> => {
    const body = (req.body || {}) as { enrollmentToken?: string; enrollment_token?: string };
    const enrollToken =
      typeof body.enrollmentToken === 'string' && body.enrollmentToken.trim()
        ? body.enrollmentToken.trim()
        : typeof body.enrollment_token === 'string' && body.enrollment_token.trim()
          ? body.enrollment_token.trim()
          : '';
    if (enrollToken) {
      return { mode: 'enrollment', token: enrollToken };
    }
    const authHeader = req.headers.authorization;
    if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
      const candidate = authHeader.slice(7).trim();
      let handled = false;
      requireAuth(req, res, () => {
        handled = true;
      });
      if (!handled) {
        // Fallback: allow FastAPI-issued 2fa_enroll bearer token forwarded via Authorization header
        if (candidate && FASTAPI_BACKEND_URL && !res.headersSent) {
          return { mode: 'enrollment', token: candidate };
        }
        return null;
      }
      const p = (req as AuthenticatedRequest).authPayload;
      if (p) {
        return {
          mode: 'bff',
          actingUser: { sub: p.sub, role: p.role, clientIp: resolveTrustedIp(req) },
        };
      }
    }
    if (!res.headersSent) {
      res.status(401).json({ error: 'Yêu cầu xác thực phiên đăng nhập hoặc token ghi danh 2FA.' });
    }
    return null;
  };

  app.post('/api/auth/2fa/setup', asyncHandler(async (req: Request, res: Response) => {
    if (!FASTAPI_BACKEND_URL) {
      res.status(400).json({ error: 'Chế độ mô phỏng không hỗ trợ thiết lập TOTP trên máy chủ.' });
      return;
    }
    const body = (req.body || {}) as { currentCode?: string; current_code?: string; enrollmentToken?: string; enrollment_token?: string };
    const rawEnroll =
      typeof body.enrollmentToken === 'string' && body.enrollmentToken.trim()
        ? body.enrollmentToken.trim()
        : typeof body.enrollment_token === 'string' && body.enrollment_token.trim()
          ? body.enrollment_token.trim()
          : '';
    const currentCode =
      typeof body.currentCode === 'string'
        ? body.currentCode.trim()
        : typeof body.current_code === 'string'
          ? body.current_code.trim()
          : '';
    const clientIp = resolveTrustedIp(req);
    const payload = currentCode ? JSON.stringify({ current_code: currentCode }) : JSON.stringify({});

    let resp: globalThis.Response;
    try {
      if (rawEnroll) {
        resp = await fetch(`${FASTAPI_BACKEND_URL}/api/v1/auth/2fa/setup`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${rawEnroll}`,
            'X-Forwarded-For': clientIp,
            'X-Real-IP': clientIp,
          },
          body: payload,
        });
      } else {
        const authCtx = await resolveEnrollmentOrSession(req, res);
        if (!authCtx) return;
        if (authCtx.mode === 'enrollment') {
          resp = await fetch(`${FASTAPI_BACKEND_URL}/api/v1/auth/2fa/setup`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${authCtx.token}`,
              'X-Forwarded-For': clientIp,
              'X-Real-IP': clientIp,
            },
            body: payload,
          });
        } else {
          resp = await ctx.callFastApi(
            '/api/v1/auth/2fa/setup',
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: payload,
            },
            authCtx.actingUser,
          );
        }
      }
    } catch {
      res.status(502).json({ error: 'Không kết nối được máy chủ xác thực FastAPI.' });
      return;
    }

    const data = (await resp.json().catch(() => ({}))) as {
      ok?: boolean;
      secret?: string;
      otpauth_uri?: string;
      totp_enabled?: boolean;
      detail?: string;
      error?: string;
    };
    if (!resp.ok) {
      res.status(resp.status).json({ error: data.detail || data.error || 'Không thể khởi tạo 2FA.' });
      return;
    }
    res.json({
      ok: true,
      secret: data.secret,
      otpauth_uri: data.otpauth_uri,
      otpauthUri: data.otpauth_uri,
      totp_enabled: Boolean(data.totp_enabled),
    });
  }));

  app.post('/api/auth/2fa/verify', asyncHandler(async (req: Request, res: Response) => {
    if (!FASTAPI_BACKEND_URL) {
      res.status(400).json({ error: 'Chế độ mô phỏng không hỗ trợ xác minh TOTP trên máy chủ.' });
      return;
    }
    const body = (req.body || {}) as { code?: string; enrollmentToken?: string; enrollment_token?: string };
    const code = typeof body.code === 'string' ? body.code.trim() : '';
    if (!/^\d{6}$/.test(code)) {
      res.status(400).json({ error: 'Mã TOTP phải gồm đúng 6 chữ số.' });
      return;
    }
    const rawEnroll =
      typeof body.enrollmentToken === 'string' && body.enrollmentToken.trim()
        ? body.enrollmentToken.trim()
        : typeof body.enrollment_token === 'string' && body.enrollment_token.trim()
          ? body.enrollment_token.trim()
          : '';
    const clientIp = resolveTrustedIp(req);
    const payload = JSON.stringify({ code });

    let resp: globalThis.Response;
    try {
      if (rawEnroll) {
        resp = await fetch(`${FASTAPI_BACKEND_URL}/api/v1/auth/2fa/verify`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${rawEnroll}`,
            'X-Forwarded-For': clientIp,
            'X-Real-IP': clientIp,
          },
          body: payload,
        });
      } else {
        const authCtx = await resolveEnrollmentOrSession(req, res);
        if (!authCtx) return;
        if (authCtx.mode === 'enrollment') {
          resp = await fetch(`${FASTAPI_BACKEND_URL}/api/v1/auth/2fa/verify`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${authCtx.token}`,
              'X-Forwarded-For': clientIp,
              'X-Real-IP': clientIp,
            },
            body: payload,
          });
        } else {
          resp = await ctx.callFastApi(
            '/api/v1/auth/2fa/verify',
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: payload,
            },
            authCtx.actingUser,
          );
        }
      }
    } catch {
      res.status(502).json({ error: 'Không kết nối được máy chủ xác thực FastAPI.' });
      return;
    }

    const data = (await resp.json().catch(() => ({}))) as {
      ok?: boolean;
      totp_enabled?: boolean;
      recovery_codes?: string[];
      username?: string;
      role?: string;
      detail?: string;
      error?: string;
    };
    if (!resp.ok) {
      res.status(resp.status).json({ error: data.detail || data.error || 'Xác minh 2FA không thành công.' });
      return;
    }
    const resolvedRole = (data.role || 'viewer') as RbacRole;
    const resolvedUser = data.username || 'admin';
    const sessionToken = VALID_RBAC_ROLES.has(resolvedRole)
      ? issueBearerToken(resolvedUser, resolvedRole)
      : undefined;
    res.json({
      ok: true,
      totp_enabled: Boolean(data.totp_enabled),
      totpEnabled: Boolean(data.totp_enabled),
      recovery_codes: data.recovery_codes || [],
      recoveryCodes: data.recovery_codes || [],
      ...(sessionToken ? { token: sessionToken, username: resolvedUser, role: resolvedRole } : {}),
    });
  }));

  app.post('/api/auth/password', requireAuth, asyncHandler(async (req: Request, res: Response) => {
    if (!FASTAPI_BACKEND_URL) {
      res.status(400).json({ error: 'Chế độ mô phỏng không hỗ trợ đổi mật khẩu tài khoản backend.' });
      return;
    }
    const body = (req.body || {}) as {
      oldPassword?: string;
      newPassword?: string;
      old_password?: string;
      new_password?: string;
    };
    const oldPass =
      typeof body.oldPassword === 'string'
        ? body.oldPassword.trim()
        : typeof body.old_password === 'string'
          ? body.old_password.trim()
          : '';
    const newPass =
      typeof body.newPassword === 'string'
        ? body.newPassword.trim()
        : typeof body.new_password === 'string'
          ? body.new_password.trim()
          : '';
    if (!oldPass || !newPass) {
      res.status(400).json({ error: 'Vui lòng nhập đầy đủ mật khẩu hiện tại và mật khẩu mới.' });
      return;
    }
    if (newPass.length < 10 || newPass.length > 128) {
      res.status(400).json({ error: 'Mật khẩu mới phải từ 10–128 ký tự.' });
      return;
    }
    const actingUser = ctx.getActingUser(req);
    try {
      const resp = await ctx.callFastApi(
        '/api/v1/auth/password',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ old_password: oldPass, new_password: newPass }),
        },
        actingUser,
      );
      const data = (await resp.json().catch(() => ({}))) as { ok?: boolean; detail?: string; error?: string };
      if (!resp.ok) {
        res.status(resp.status).json({ error: data.detail || data.error || 'Đổi mật khẩu thất bại.' });
        return;
      }
      res.json({ ok: true });
    } catch {
      res.status(502).json({ error: 'Không kết nối được máy chủ xác thực FastAPI.' });
    }
  }));
}
