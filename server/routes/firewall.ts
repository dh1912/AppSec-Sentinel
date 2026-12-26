import net from 'node:net';
import type { Request, Response } from 'express';
import type { RouteContext } from './types.ts';
import type { EnforcementLayer } from '../../src/types.ts';
import { FASTAPI_BACKEND_URL } from '../config.ts';
import { asyncHandler, requireAdmin, safePathSegment } from '../rbac.ts';
import { broadcast } from '../sse.ts';
import { applyBlockIp, computeSnapshot, expireBlockedIps, saveState, state } from '../simulation.ts';

export function registerFirewallRoutes(ctx: RouteContext): void {
  const { app } = ctx;
  app.post('/api/firewall/block', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    const { ip, reason, layer, ttlMinutes } = req.body as {
      ip?: string;
      reason?: string;
      layer?: EnforcementLayer;
      ttlMinutes?: number;
    };
    const trimmedIp = (ip || '').trim();
    if (!trimmedIp || net.isIP(trimmedIp) === 0) {
      res.status(400).json({ error: 'Địa chỉ IP không đúng định dạng IPv4 hoặc IPv6.' });
      return;
    }
    if (layer !== undefined && layer !== 'WAF Nginx' && layer !== 'Firewall iptables') {
      res.status(400).json({ error: "Lớp chặn (layer) chỉ hỗ trợ 'WAF Nginx' hoặc 'Firewall iptables'." });
      return;
    }
    if (
      ttlMinutes !== undefined &&
      (typeof ttlMinutes !== 'number' || !Number.isInteger(ttlMinutes) || ttlMinutes < 0 || ttlMinutes > 525600)
    ) {
      res.status(400).json({ error: 'ttlMinutes phải là số nguyên từ 0 đến 525600 phút.' });
      return;
    }
    const cleanLayer: EnforcementLayer = layer || 'WAF Nginx';
    const cleanTtl = ttlMinutes !== undefined ? ttlMinutes : 60;
    const actingUser = ctx.getActingUser(req);
    if (ctx.getActiveDataMode() === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await ctx.callFastApi('/api/v1/firewall/block', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ip: trimmedIp,
            reason: (reason || '').trim() || 'Chặn thủ công qua SOC',
            layer: cleanLayer,
            ttl_minutes: cleanTtl,
          }),
        }, actingUser);
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string; [k: string]: unknown };
        const snapshot = await ctx.resolveCurrentSnapshot(actingUser);
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
          ...data,
          error: data.detail || data.error,
          snapshot,
        });
        return;
      } catch {
        res.status(503).json({ error: 'Backend không khả dụng – không kết nối được FastAPI backend.', backendUnavailable: true });
        return;
      }
    }
    const result = applyBlockIp({
      ip: trimmedIp,
      reason: (reason || '').trim() || 'Chặn thủ công bởi quản trị viên SOC',
      triggerType: 'Manual',
      attackType: 'Policy',
      layer: cleanLayer,
      ttlMinutes: cleanTtl,
    });
    if (!result.blocked) {
      res.status(409).json({ error: result.skippedReason });
      return;
    }
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, entry: result.entry, snapshot: computeSnapshot() });
  }));

  app.delete('/api/firewall/block/:ip', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    const targetIp = safePathSegment(req.params.ip, { allowIpv6: true, maxLength: 64 });
    if (!targetIp || net.isIP(targetIp) === 0) {
      res.status(400).json({ error: 'Tham số IP không hợp lệ.' });
      return;
    }
    const actingUser = ctx.getActingUser(req);
    if (ctx.getActiveDataMode() === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await ctx.callFastApi(`/api/v1/firewall/block/${encodeURIComponent(targetIp)}`, {
          method: 'DELETE',
        }, actingUser);
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string };
        const snapshot = await ctx.resolveCurrentSnapshot(actingUser);
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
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
    state.blockedIps = state.blockedIps.filter((item) => item.ip !== targetIp);
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, snapshot: computeSnapshot() });
  }));

  app.post('/api/firewall/resync', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    const actingUser = ctx.getActingUser(req);
    if (ctx.getActiveDataMode() === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await ctx.callFastApi('/api/v1/firewall/resync', { method: 'POST' }, actingUser);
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
    expireBlockedIps();
    const snapshot = computeSnapshot();
    broadcast('snapshot', snapshot);
    res.json({ ok: true, snapshot });
  }));

  app.post('/api/firewall/whitelist', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    const { ip, label } = req.body as { ip?: string; label?: string };
    const trimmedIp = (ip || '').trim();
    if (!trimmedIp || net.isIP(trimmedIp) === 0) {
      res.status(400).json({ error: 'Địa chỉ IP không đúng định dạng IPv4 hoặc IPv6.' });
      return;
    }
    const actingUser = ctx.getActingUser(req);
    if (ctx.getActiveDataMode() === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await ctx.callFastApi('/api/v1/firewall/whitelist', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ip: trimmedIp, label: (label || '').trim() || 'IP tin cậy' }),
        }, actingUser);
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string };
        const snapshot = await ctx.resolveCurrentSnapshot(actingUser);
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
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
    if (!state.whitelist.some((w) => w.ip === trimmedIp)) {
      state.whitelist.unshift({
        ip: trimmedIp,
        label: (label || '').trim() || 'IP tin cậy',
        addedAt: new Date().toISOString(),
      });
    }
    state.blockedIps = state.blockedIps.filter((b) => b.ip !== trimmedIp);
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, snapshot: computeSnapshot() });
  }));

  app.delete('/api/firewall/whitelist/:ip', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    const targetIp = safePathSegment(req.params.ip, { allowIpv6: true, maxLength: 64 });
    if (!targetIp || net.isIP(targetIp) === 0) {
      res.status(400).json({ error: 'Tham số IP không hợp lệ.' });
      return;
    }
    const actingUser = ctx.getActingUser(req);
    if (ctx.getActiveDataMode() === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await ctx.callFastApi(`/api/v1/firewall/whitelist/${encodeURIComponent(targetIp)}`, {
          method: 'DELETE',
        }, actingUser);
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string };
        const snapshot = await ctx.resolveCurrentSnapshot(actingUser);
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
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
    state.whitelist = state.whitelist.filter((w) => w.ip !== targetIp);
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, snapshot: computeSnapshot() });
  }));


  app.patch('/api/rules/:id', ...requireAdmin, asyncHandler(async (req: Request, res: Response) => {
    const ruleId = safePathSegment(req.params.id);
    if (!ruleId) {
      res.status(400).json({ error: 'Mã quy tắc không hợp lệ.' });
      return;
    }
    const { enabled, autoBlock, thresholdValue, blockTtlMinutes, mode } = req.body as {
      enabled?: boolean;
      autoBlock?: boolean;
      thresholdValue?: number;
      blockTtlMinutes?: number;
      mode?: 'enforce' | 'detect_only';
    };
    if (enabled !== undefined && typeof enabled !== 'boolean') {
      res.status(400).json({ error: 'Trường enabled phải là kiểu boolean.' });
      return;
    }
    if (autoBlock !== undefined && typeof autoBlock !== 'boolean') {
      res.status(400).json({ error: 'Trường autoBlock phải là kiểu boolean.' });
      return;
    }
    if (mode !== undefined && mode !== 'enforce' && mode !== 'detect_only') {
      res.status(400).json({ error: "Chế độ quy tắc chỉ hỗ trợ 'enforce' hoặc 'detect_only'." });
      return;
    }
    if (
      thresholdValue !== undefined &&
      (typeof thresholdValue !== 'number' ||
        !Number.isInteger(thresholdValue) ||
        thresholdValue < 1 ||
        thresholdValue > 100000)
    ) {
      res.status(400).json({ error: 'thresholdValue phải là số nguyên từ 1 đến 100000.' });
      return;
    }
    if (
      blockTtlMinutes !== undefined &&
      (typeof blockTtlMinutes !== 'number' ||
        !Number.isInteger(blockTtlMinutes) ||
        blockTtlMinutes < 0 ||
        blockTtlMinutes > 525600)
    ) {
      res.status(400).json({ error: 'blockTtlMinutes phải là số nguyên từ 0 đến 525600 phút.' });
      return;
    }
    const actingUser = ctx.getActingUser(req);
    if (ctx.getActiveDataMode() === 'fastapi' && FASTAPI_BACKEND_URL) {
      try {
        const resp = await ctx.callFastApi(`/api/v1/rules/${encodeURIComponent(ruleId)}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            enabled,
            auto_block: autoBlock,
            threshold_value: thresholdValue,
            block_ttl_minutes: blockTtlMinutes,
            mode,
          }),
        }, actingUser);
        const data = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string };
        const snapshot = await ctx.resolveCurrentSnapshot(actingUser);
        if (resp.ok) broadcast('snapshot', snapshot);
        res.status(resp.status).json({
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
    const rule = state.rules.find((r) => r.id === ruleId);
    if (!rule) {
      res.status(404).json({ error: 'Không tìm thấy quy tắc.' });
      return;
    }
    if (typeof enabled === 'boolean') rule.enabled = enabled;
    if (typeof autoBlock === 'boolean') rule.autoBlock = autoBlock;
    if (mode === 'enforce' || mode === 'detect_only') rule.mode = mode;
    if (thresholdValue !== undefined) {
      rule.thresholdValue = thresholdValue;
      if (rule.attackType === 'Brute-force') {
        rule.thresholdText = `> ${rule.thresholdValue} lần thất bại / ${rule.windowSeconds} giây`;
      } else if (rule.attackType === 'DDoS') {
        rule.thresholdText = `> ${rule.thresholdValue} request / ${rule.windowSeconds} giây`;
      }
    }
    if (blockTtlMinutes !== undefined) {
      rule.blockTtlMinutes = blockTtlMinutes;
    }
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, rule, snapshot: computeSnapshot() });
  }));


}
