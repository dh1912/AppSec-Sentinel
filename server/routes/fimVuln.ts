import type { Request, Response } from 'express';
import type { RouteContext } from './types.ts';
import type { FimFileEntry } from '../../src/types.ts';
import { FASTAPI_BACKEND_URL } from '../config.ts';
import { asyncHandler, requireAdmin, requireAnalyst, safePathSegment } from '../rbac.ts';
import { broadcast } from '../sse.ts';
import { computeSnapshot, generateUniqueId, saveState, sha256, state } from '../simulation.ts';

export function registerFimVulnRoutes(ctx: RouteContext): void {
  const { app } = ctx;
  app.post('/api/fim', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    const { path: filePath, service } = req.body as { path?: string; service?: string };
    const cleanPath = (filePath || '').trim();
    if (!cleanPath) {
      res.status(400).json({ error: 'Vui lòng nhập đường dẫn tệp cần giám sát.' });
      return;
    }
    const actingUser = ctx.getActingUser(req);

    if (ctx.getActiveDataMode() === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await ctx.callFastApi('/api/v1/fim', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            path: cleanPath,
            service: (service || '').trim() || 'Watched App Service',
          }),
        }, actingUser);
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string; [k: string]: unknown };
        const snapshot = await ctx.resolveCurrentSnapshot(actingUser);
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ...data,
          ok: resp.ok,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(503).json({ error: 'Backend không khả dụng – không kết nối được FastAPI backend.', backendUnavailable: true });
        return;
      }
    }

    if (state.fimFiles.some((f) => f.path === cleanPath)) {
      res.status(409).json({ error: 'Đường dẫn tệp này đã có trong danh sách giám sát FIM.' });
      return;
    }
    const hash = sha256(`baseline-${cleanPath}-${Date.now()}`);
    const entry: FimFileEntry = {
      id: generateUniqueId('FIM', new Set(state.fimFiles.map((f) => f.id))),
      path: cleanPath,
      service: (service || '').trim() || 'Watched App Service',
      baselineSha256: hash,
      currentSha256: hash,
      lastChecked: new Date().toISOString(),
      status: 'Verified',
      isSimulated: true,
    };
    state.fimFiles.push(entry);
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, isSimulated: true, file: entry, snapshot: computeSnapshot() });
  }));

  app.post('/api/fim/scan', ...requireAnalyst, asyncHandler(async (req: Request, res: Response) => {
    const actingUser = ctx.getActingUser(req);
    if (ctx.getActiveDataMode() === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await ctx.callFastApi('/api/v1/fim/scan', { method: 'POST' }, actingUser);
        const data = (await resp.json().catch(() => ({}))) as {
          checked_count?: number;
          modified_count?: number;
          missing_count?: number;
          detail?: string;
          error?: string;
        };
        const snapshot = await ctx.resolveCurrentSnapshot(actingUser);
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ok: resp.ok,
          checkedCount: data.checked_count ?? 0,
          modifiedCount: data.modified_count ?? 0,
          missingCount: data.missing_count ?? 0,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(503).json({ error: 'Backend không khả dụng – không kết nối được FastAPI backend.', backendUnavailable: true });
        return;
      }
    }
    const now = new Date().toISOString();
    for (const file of state.fimFiles) {
      file.lastChecked = now;
    }
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, isSimulated: true, checkedCount: state.fimFiles.length, snapshot: computeSnapshot() });
  }));

  app.post('/api/fim/:id/restore', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    const fimId = safePathSegment(req.params.id);
    if (!fimId) {
      res.status(400).json({ error: 'Mã tệp FIM không hợp lệ.' });
      return;
    }
    const { mode } = req.body as {
      mode?: 'recheck_file' | 'accept_new_baseline' | 'restore_baseline' | 'reset_simulation';
    };
    const normalizedMode = mode === 'accept_new_baseline' ? 'accept_new_baseline' : 'recheck_file';
    const actingUser = ctx.getActingUser(req);

    if (ctx.getActiveDataMode() === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await ctx.callFastApi(`/api/v1/fim/${encodeURIComponent(fimId)}/restore`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode: normalizedMode }),
        }, actingUser);
        const data = (await resp.json().catch(() => ({}))) as {
          detail?: string;
          error?: string;
          message?: string;
          [k: string]: unknown;
        };
        const snapshot = await ctx.resolveCurrentSnapshot(actingUser);
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ...data,
          ok: resp.ok,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(503).json({ error: 'Backend không khả dụng – không kết nối được FastAPI backend.', backendUnavailable: true });
        return;
      }
    }

    const file = state.fimFiles.find((f) => f.id === fimId);
    if (!file) {
      res.status(404).json({ error: 'Không tìm thấy tệp FIM.' });
      return;
    }
    if (normalizedMode === 'accept_new_baseline') {
      file.baselineSha256 = file.currentSha256;
    } else {
      file.currentSha256 = file.baselineSha256;
    }
    file.status = 'Verified';
    file.changedBy = undefined;
    file.lastChecked = new Date().toISOString();
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, isSimulated: true, file, snapshot: computeSnapshot() });
  }));

  app.post('/api/vulns/scan', ...requireAnalyst, asyncHandler(async (req: Request, res: Response) => {
    const actingUser = ctx.getActingUser(req);
    if (ctx.getActiveDataMode() === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await ctx.callFastApi('/api/v1/vulns/scan', { method: 'POST' }, actingUser);
        const data = (await resp.json().catch(() => ({}))) as {
          added_count?: number;
          resolved_count?: number;
          findings?: unknown[];
          detail?: string;
          error?: string;
        };
        const snapshot = await ctx.resolveCurrentSnapshot(actingUser);
        if (!resp.ok) {
          res.status(resp.status).json({
            ok: false,
            error: data.detail || data.error || `Quét lỗ hổng thất bại (HTTP ${resp.status}).`,
            snapshot,
          });
          return;
        }
        broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ok: true,
          addedCount: data.added_count ?? 0,
          resolvedCount: data.resolved_count ?? 0,
          total: data.findings?.length ?? 0,
          snapshot,
        });
        return;
      } catch {
        res.status(503).json({ error: 'Backend không khả dụng – không kết nối được FastAPI backend.', backendUnavailable: true });
        return;
      }
    }
    const now = new Date().toISOString();
    const extraId = 'CVE-2024-47874';
    let addedCount = 0;
    if (!state.vulns.some((v) => v.cveId === extraId)) {
      state.vulns.unshift({
        id: generateUniqueId('VULN', new Set(state.vulns.map((v) => v.id))),
        cveId: extraId,
        title: 'Starlette < 0.40.0 có nguy cơ cạn kiệt bộ nhớ khi phân tích multipart form lớn',
        component: 'starlette==0.38.6 (fastapi dependency)',
        cvss: 8.7,
        severity: 'High',
        remediation: 'Nâng cấp fastapi>=0.115.6 và starlette>=0.40.0 trong requirements.txt.',
        status: 'Open',
        detectedAt: now,
      });
      addedCount = 1;
    }
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, isSimulated: true, addedCount, total: state.vulns.length, snapshot: computeSnapshot() });
  }));

  app.patch('/api/vulns/:id', ...requireAnalyst, asyncHandler(async (req: Request, res: Response) => {
    const vulnId = safePathSegment(req.params.id);
    if (!vulnId) {
      res.status(400).json({ error: 'Mã lỗ hổng không hợp lệ.' });
      return;
    }
    const actingUser = ctx.getActingUser(req);
    if (ctx.getActiveDataMode() === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await ctx.callFastApi(`/api/v1/vulns/${encodeURIComponent(vulnId)}`, {
          method: 'PATCH',
        }, actingUser);
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string; [k: string]: unknown };
        const snapshot = await ctx.resolveCurrentSnapshot(actingUser);
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ...data,
          ok: resp.ok,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(503).json({ error: 'Backend không khả dụng – không kết nối được FastAPI backend.', backendUnavailable: true });
        return;
      }
    }
    const vuln = state.vulns.find((v) => v.id === vulnId);
    if (!vuln) {
      res.status(404).json({ error: 'Không tìm thấy lỗ hổng.' });
      return;
    }
    vuln.status = vuln.status === 'Open' ? 'Mitigated' : 'Open';
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, vuln, snapshot: computeSnapshot() });
  }));


}
