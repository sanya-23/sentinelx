import { AttackEvent } from '../types';

type EventCallback = (event: AttackEvent) => void;
type StatusCallback = (connected: boolean) => void;

class WebSocketClient {
  private socket: WebSocket | null = null;
  private reconnectTimeout: any = null;
  private pingInterval: any = null;
  private eventListeners: Set<EventCallback> = new Set();
  private statusListeners: Set<StatusCallback> = new Set();
  private isConnected: boolean = false;
  private recentEventIds: Set<string> = new Set();
  private retryDelayMs: number = 3000;

  constructor() {
    // Only connect in browser environment
    if (typeof window !== 'undefined') {
      this.connect();
    }
  }

private getSocketUrl(): string {
  const backendUrl = import.meta.env.VITE_API_URL;
  const backend = backendUrl ? new URL(backendUrl) : window.location;

  const protocol = backend.protocol === 'https:' ? 'wss:' : 'ws:';
  const host = backend.host;

  const token = localStorage.getItem('sentinelx_token');

  return token
    ? `${protocol}//${host}/ws/events?token=${encodeURIComponent(token)}`
    : `${protocol}//${host}/ws/events`;
}

  public connect(): void {
    if (this.socket && (this.socket.readyState === WebSocket.OPEN || this.socket.readyState === WebSocket.CONNECTING)) {
      return;
    }

    try {
      const url = this.getSocketUrl();
      this.socket = new WebSocket(url);

      this.socket.onopen = () => {
        this.isConnected = true;
        this.retryDelayMs = 3000;
        this.notifyStatus(true);
        this.startHeartbeat();
      };

      this.socket.onmessage = (event) => {
        try {
          if (event.data === 'pong') return;
          const data = JSON.parse(event.data);

          if (data.type === 'NEW_EVENT' && data.event) {
            const evt: AttackEvent = data.event;
            // Deduplicate to prevent re-processing identical events
            if (this.recentEventIds.has(evt.id)) {
              return;
            }
            this.recentEventIds.add(evt.id);
            if (this.recentEventIds.size > 200) {
              const firstId = this.recentEventIds.values().next().value;
              if (firstId) this.recentEventIds.delete(firstId);
            }

            // Notify all subscribers
            this.eventListeners.forEach((callback) => {
              try {
                callback(evt);
              } catch (err) {
                console.error('[WS] Subscriber callback error:', err);
              }
            });
          }
        } catch (err) {
          console.error('[WS] Failed to parse message:', err);
        }
      };

      this.socket.onclose = () => {
        this.handleDisconnect();
      };

      this.socket.onerror = () => {
        this.handleDisconnect();
      };
    } catch (err) {
      this.handleDisconnect();
    }
  }

  private handleDisconnect(): void {
    if (this.isConnected) {
      this.isConnected = false;
      this.notifyStatus(false);
    }
    this.stopHeartbeat();

    if (this.reconnectTimeout) {
      clearTimeout(this.reconnectTimeout);
    }
    this.reconnectTimeout = setTimeout(() => {
      this.retryDelayMs = Math.min(this.retryDelayMs * 1.5, 10000);
      this.connect();
    }, this.retryDelayMs);
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    this.pingInterval = setInterval(() => {
      if (this.socket && this.socket.readyState === WebSocket.OPEN) {
        this.socket.send('ping');
      }
    }, 15000);
  }

  private stopHeartbeat(): void {
    if (this.pingInterval) {
      clearInterval(this.pingInterval);
      this.pingInterval = null;
    }
  }

  private notifyStatus(status: boolean): void {
    this.statusListeners.forEach((cb) => cb(status));
  }

  public subscribeEvents(callback: EventCallback): () => void {
    this.eventListeners.add(callback);
    return () => {
      this.eventListeners.delete(callback);
    };
  }

  public subscribeStatus(callback: StatusCallback): () => void {
    this.statusListeners.add(callback);
    callback(this.isConnected);
    return () => {
      this.statusListeners.delete(callback);
    };
  }

  public getStatus(): boolean {
    return this.isConnected;
  }
}

export const wsService = new WebSocketClient();
