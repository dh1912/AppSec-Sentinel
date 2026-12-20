import { useEffect } from 'react';
import type { SentinelSnapshot } from '../types';

export interface UseAlertsStreamOptions {
  authToken: string | null;
  authFetch: (input: string, init?: RequestInit) => Promise<Response>;
  onSnapshot: (snapshot: SentinelSnapshot) => void;
  onLoadingChange: (loading: boolean) => void;
  onStreamStatusChange: (connected: boolean) => void;
  onBackendUnavailableChange?: (unavailable: boolean, message?: string) => void;
  onUnauthorized: () => void;
  onToast: (message: string, kind?: 'info' | 'error') => void;
}

export function useAlertsStream({
  authToken,
  authFetch,
  onSnapshot,
  onLoadingChange,
  onStreamStatusChange,
  onBackendUnavailableChange,
  onUnauthorized,
  onToast,
}: UseAlertsStreamOptions) {
  useEffect(() => {
    if (!authToken) {
      onLoadingChange(false);
      onStreamStatusChange(false);
      onBackendUnavailableChange?.(false);
      return;
    }

    let cancelled = false;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let streamController: AbortController | null = null;

    onLoadingChange(true);
    authFetch('/api/snapshot')
      .then(async (res) => {
        if (!res.ok) {
          const errBody = (await res.json().catch(() => ({}))) as { error?: string; backendUnavailable?: boolean };
          if (res.status === 503 && errBody.backendUnavailable) {
            if (!cancelled) {
              onBackendUnavailableChange?.(true, errBody.error || 'Backend không khả dụng');
            }
            throw new Error(errBody.error || 'Backend không khả dụng');
          }
          throw new Error(`HTTP ${res.status}`);
        }
        return (await res.json()) as SentinelSnapshot;
      })
      .then((data) => {
        if (!cancelled) {
          onBackendUnavailableChange?.(false);
          onSnapshot(data);
          onLoadingChange(false);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          onLoadingChange(false);
          onToast(
            err instanceof Error && err.message.includes('Backend không khả dụng')
              ? err.message
              : 'Không thể tải dữ liệu từ máy chủ phân tích.',
            'error',
          );
        }
      });

    const connectSse = async () => {
      streamController = new AbortController();
      try {
        const res = await fetch('/api/stream', {
          headers: { Authorization: `Bearer ${authToken}` },
          signal: streamController.signal,
        });
        if (res.status === 401) {
          if (!cancelled) onUnauthorized();
          return;
        }
        if (!res.ok || !res.body) {
          throw new Error(`SSE HTTP ${res.status}`);
        }
        if (!cancelled) onStreamStatusChange(true);

        const reader = res.body.getReader();
        const decoder = new TextDecoder('utf-8');
        let buffer = '';

        while (!cancelled) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          let separatorIndex = buffer.indexOf('\n\n');
          while (separatorIndex !== -1) {
            const rawFrame = buffer.slice(0, separatorIndex);
            buffer = buffer.slice(separatorIndex + 2);
            separatorIndex = buffer.indexOf('\n\n');

            if (!rawFrame.trim() || rawFrame.startsWith(':')) continue;
            let eventName = 'message';
            const dataLines: string[] = [];
            for (const line of rawFrame.split(/\r?\n/)) {
              if (line.startsWith('event:')) {
                eventName = line.slice(6).trim();
              } else if (line.startsWith('data:')) {
                dataLines.push(line.slice(5).trimStart());
              }
            }
            if (eventName === 'snapshot' && dataLines.length > 0) {
              try {
                const parsed = JSON.parse(dataLines.join('\n')) as SentinelSnapshot;
                if (!cancelled) {
                  onBackendUnavailableChange?.(false);
                  onSnapshot(parsed);
                  onLoadingChange(false);
                  onStreamStatusChange(true);
                }
              } catch {
                // Ignore malformed SSE packet
              }
            } else if (eventName === 'backend_error' && dataLines.length > 0) {
              try {
                const errPayload = JSON.parse(dataLines.join('\n')) as { error?: string };
                if (!cancelled) {
                  onBackendUnavailableChange?.(true, errPayload.error || 'Backend không khả dụng');
                }
              } catch {
                if (!cancelled) onBackendUnavailableChange?.(true, 'Backend không khả dụng');
              }
            } else if (eventName === 'alert' && dataLines.length > 0) {
              try {
                const alert = JSON.parse(dataLines.join('\n')) as {
                  attack_type?: string;
                  source_ip?: string;
                  path?: string;
                };
                if (!cancelled && alert.attack_type) {
                  onToast(
                    alert.path
                      ? `Cảnh báo ${alert.attack_type}: ${alert.path}`
                      : `Cảnh báo ${alert.attack_type} từ ${alert.source_ip || 'mạng ngoài'}.`,
                  );
                }
              } catch {
                // Ignore malformed alert packet
              }
            }
          }
        }
      } catch {
        // Reconnect below unless aborted/unmounted
      }

      if (!cancelled) {
        onStreamStatusChange(false);
        reconnectTimer = setTimeout(connectSse, 3000);
      }
    };

    connectSse();

    return () => {
      cancelled = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (streamController) streamController.abort();
    };
  }, [authFetch, authToken, onBackendUnavailableChange, onLoadingChange, onSnapshot, onStreamStatusChange, onToast, onUnauthorized]);
}
