import type { Request, Response } from 'express';
import type { RouteContext } from './types.ts';
import { requireAdmin, requireAnalyst } from '../rbac.ts';
import { broadcast } from '../sse.ts';
import { computeSnapshot, saveState, state } from '../simulation.ts';

export function registerMiscRoutes(ctx: RouteContext): void {
  const { app } = ctx;
  app.patch('/api/roadmap/:taskId', ...requireAnalyst, (req: Request, res: Response) => {
    const task = state.roadmap.find((t) => t.id === req.params.taskId);
    if (!task) {
      res.status(404).json({ error: 'Không tìm thấy đầu việc lộ trình.' });
      return;
    }
    task.completed = !task.completed;
    saveState(state);
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, task, snapshot: computeSnapshot() });
  });

  app.post('/api/reset', ...requireAdmin, (_req: Request, res: Response) => {
    ctx.resetSimulationState();
    broadcast('snapshot', computeSnapshot());
    res.json({ ok: true, snapshot: computeSnapshot() });
  });
}
