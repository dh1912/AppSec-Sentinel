import type { Request, Response } from 'express';
import type { RouteContext } from './types.ts';
import { type RbacRole, USERNAME_RE, VALID_RBAC_ROLES, asyncHandler, requireAdmin, safePathSegment } from '../rbac.ts';
import { FASTAPI_BACKEND_URL } from '../config.ts';

export function registerUserRoutes(ctx: RouteContext): void {
  const { app } = ctx;

  app.get('/api/users', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    if (!FASTAPI_BACKEND_URL) {
      res.status(400).json({ error: 'Quản lý người dùng yêu cầu kết nối FastAPI backend.' });
      return;
    }
    try {
      const resp = await ctx.callFastApi('/api/v1/users', { method: 'GET' }, ctx.getActingUser(req));
      const data = (await resp.json().catch(() => ([]))) as unknown;
      if (!resp.ok) {
        const err = (data as { detail?: string; error?: string }) || {};
        res.status(resp.status).json({ error: err.detail || err.error || 'Không thể tải danh sách người dùng.' });
        return;
      }
      res.json(data);
    } catch {
      res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
    }
  }));

  app.post('/api/users', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    if (!FASTAPI_BACKEND_URL) {
      res.status(400).json({ error: 'Quản lý người dùng yêu cầu kết nối FastAPI backend.' });
      return;
    }
    const body = (req.body || {}) as { username?: string; role?: string; password?: string };
    const username = typeof body.username === 'string' ? body.username.trim() : '';
    const role = (typeof body.role === 'string' ? body.role.trim() : '') as RbacRole;
    const password = typeof body.password === 'string' ? body.password.trim() : '';

    if (!USERNAME_RE.test(username)) {
      res.status(400).json({ error: 'Tên người dùng chỉ gồm chữ, số, ., _, - (2–64 ký tự).' });
      return;
    }
    if (!VALID_RBAC_ROLES.has(role)) {
      res.status(400).json({ error: 'Vai trò không hợp lệ (viewer, analyst, admin).' });
      return;
    }
    if (password.length < 10 || password.length > 128) {
      res.status(400).json({ error: 'Mật khẩu phải từ 10–128 ký tự.' });
      return;
    }

    try {
      const resp = await ctx.callFastApi(
        '/api/v1/users',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, role, password }),
        },
        ctx.getActingUser(req),
      );
      const data = (await resp.json().catch(() => ({}))) as { ok?: boolean; detail?: string; error?: string };
      if (!resp.ok) {
        res.status(resp.status).json({ error: data.detail || data.error || 'Không thể tạo người dùng.' });
        return;
      }
      res.status(resp.status).json(data);
    } catch {
      res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
    }
  }));

  app.patch('/api/users/:username', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    if (!FASTAPI_BACKEND_URL) {
      res.status(400).json({ error: 'Quản lý người dùng yêu cầu kết nối FastAPI backend.' });
      return;
    }
    const username = safePathSegment(req.params.username, { maxLength: 64 });
    const role = (typeof (req.body as { role?: string })?.role === 'string'
      ? (req.body as { role: string }).role.trim()
      : '') as RbacRole;
    if (!username || !USERNAME_RE.test(username)) {
      res.status(400).json({ error: 'Tên người dùng không hợp lệ.' });
      return;
    }
    if (!VALID_RBAC_ROLES.has(role)) {
      res.status(400).json({ error: 'Vai trò không hợp lệ (viewer, analyst, admin).' });
      return;
    }
    try {
      const resp = await ctx.callFastApi(
        `/api/v1/users/${encodeURIComponent(username)}`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ role }),
        },
        ctx.getActingUser(req),
      );
      const data = (await resp.json().catch(() => ({}))) as { ok?: boolean; detail?: string; error?: string };
      if (!resp.ok) {
        res.status(resp.status).json({ error: data.detail || data.error || 'Không thể cập nhật vai trò người dùng.' });
        return;
      }
      res.json(data);
    } catch {
      res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
    }
  }));

  app.post('/api/users/:username/password', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    if (!FASTAPI_BACKEND_URL) {
      res.status(400).json({ error: 'Quản lý người dùng yêu cầu kết nối FastAPI backend.' });
      return;
    }
    const username = safePathSegment(req.params.username, { maxLength: 64 });
    const password = typeof (req.body as { password?: string })?.password === 'string'
      ? (req.body as { password: string }).password.trim()
      : '';
    if (!username || !USERNAME_RE.test(username)) {
      res.status(400).json({ error: 'Tên người dùng không hợp lệ.' });
      return;
    }
    if (password.length < 10 || password.length > 128) {
      res.status(400).json({ error: 'Mật khẩu mới phải từ 10–128 ký tự.' });
      return;
    }
    try {
      const resp = await ctx.callFastApi(
        `/api/v1/users/${encodeURIComponent(username)}/password`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ password }),
        },
        ctx.getActingUser(req),
      );
      const data = (await resp.json().catch(() => ({}))) as { ok?: boolean; detail?: string; error?: string };
      if (!resp.ok) {
        res.status(resp.status).json({ error: data.detail || data.error || 'Không thể đặt lại mật khẩu người dùng.' });
        return;
      }
      res.json(data);
    } catch {
      res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
    }
  }));

  app.delete('/api/users/:username', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    if (!FASTAPI_BACKEND_URL) {
      res.status(400).json({ error: 'Quản lý người dùng yêu cầu kết nối FastAPI backend.' });
      return;
    }
    const username = safePathSegment(req.params.username, { maxLength: 64 });
    if (!username || !USERNAME_RE.test(username)) {
      res.status(400).json({ error: 'Tên người dùng không hợp lệ.' });
      return;
    }
    try {
      const resp = await ctx.callFastApi(
        `/api/v1/users/${encodeURIComponent(username)}`,
        { method: 'DELETE' },
        ctx.getActingUser(req),
      );
      const data = (await resp.json().catch(() => ({}))) as { ok?: boolean; detail?: string; error?: string };
      if (!resp.ok) {
        res.status(resp.status).json({ error: data.detail || data.error || 'Không thể xóa người dùng.' });
        return;
      }
      res.json(data);
    } catch {
      res.status(502).json({ error: 'Không kết nối được FastAPI backend.' });
    }
  }));
}
