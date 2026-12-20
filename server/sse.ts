import type { Response } from 'express';

export const MAX_SSE_CLIENTS = Number(process.env.MAX_SSE_CLIENTS || 100);
export const sseClients = new Set<Response>();
const congestedClients = new WeakSet<Response>();

export function safeSseWrite(client: Response, chunk: string): boolean {
  if (client.writableEnded || client.destroyed) {
    sseClients.delete(client);
    return false;
  }
  try {
    const ok = client.write(chunk);
    if (!ok) {
      if (congestedClients.has(client)) {
        sseClients.delete(client);
        try {
          client.end();
        } catch {
          // Ignore close error
        }
        return false;
      }
      congestedClients.add(client);
      const timer = setTimeout(() => {
        if (congestedClients.has(client)) {
          sseClients.delete(client);
          try {
            client.end();
          } catch {
            // Ignore timeout close error
          }
        }
      }, 5000);
      client.once('drain', () => {
        clearTimeout(timer);
        congestedClients.delete(client);
      });
    }
    return true;
  } catch {
    sseClients.delete(client);
    return false;
  }
}

export function broadcast(eventName: string, data: unknown): void {
  const payload = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const client of sseClients) {
    safeSseWrite(client, payload);
  }
}
