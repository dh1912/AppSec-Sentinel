import type { Express, Request } from 'express';
import type { RbacRole } from '../rbac.ts';
import type { SentinelSnapshot } from '../../src/types.ts';

export interface ActingUser {
  sub: string;
  role: RbacRole;
  ver?: number;
  clientIp?: string;
}

export interface RouteContext {
  app: Express;
  getActiveDataMode: () => 'simulation' | 'fastapi';
  setActiveDataMode: (mode: 'simulation' | 'fastapi') => void;
  getActingUser: (req: Request) => ActingUser | undefined;
  callFastApi: (
    apiPath: string,
    init?: RequestInit,
    actingUser?: ActingUser,
  ) => Promise<globalThis.Response>;
  resolveCurrentSnapshot: (actingUser?: ActingUser) => Promise<SentinelSnapshot>;
  ensureFastApiWsBridge: () => Promise<void>;
  stopFastApiWsBridge: () => void;
  resetSimulationState: () => void;
}
