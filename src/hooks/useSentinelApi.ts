import { useCallback } from 'react';

export interface UseSentinelApiOptions {
  authToken: string | null;
  onUnauthorized: () => void;
}

export function useSentinelApi({ authToken, onUnauthorized }: UseSentinelApiOptions) {
  const authFetch = useCallback(
    async (input: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers || {});
      if (authToken) {
        headers.set('Authorization', `Bearer ${authToken}`);
      }
      if (init.body && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      const res = await fetch(input, { ...init, headers });
      if (res.status === 401) {
        onUnauthorized();
      }
      return res;
    },
    [authToken, onUnauthorized],
  );

  return { authFetch };
}
