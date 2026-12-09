import { useEffect, useRef, useSyncExternalStore } from "react";
import { queryClient } from "./api";

type Handler = (data: any) => void;

class EventStream {
  private handlers = new Map<string, Set<Handler>>();
  private retry = 1000;
  private status: "connecting" | "open" | "closed" = "closed";
  private listeners = new Set<() => void>();
  private started = false;

  start() {
    if (this.started) return;
    this.started = true;
    this.connect();
  }

  private setStatus(s: typeof this.status) {
    this.status = s;
    this.listeners.forEach((l) => l());
  }

  private connect() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    this.setStatus("connecting");
    const ws = new WebSocket(`${proto}://${location.host}/api/v1/events`);
    ws.onopen = () => {
      this.retry = 1000;
      this.setStatus("open");
      // refresh everything that may have changed while disconnected
      queryClient.invalidateQueries();
    };
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data) as { topic: string; data: unknown };
        this.handlers.get(msg.topic)?.forEach((h) => h(msg.data));
        this.handlers.get("*")?.forEach((h) => h(msg));
        defaultInvalidation(msg.topic, msg.data);
      } catch {
        /* ignore */
      }
    };
    ws.onclose = () => {
      this.setStatus("closed");
      setTimeout(() => this.connect(), this.retry);
      this.retry = Math.min(this.retry * 2, 15000);
    };
  }

  on(topic: string, handler: Handler) {
    if (!this.handlers.has(topic)) this.handlers.set(topic, new Set());
    this.handlers.get(topic)!.add(handler);
    return () => {
      this.handlers.get(topic)?.delete(handler);
    };
  }

  subscribeStatus = (l: () => void) => {
    this.listeners.add(l);
    return () => {
      this.listeners.delete(l);
    };
  };
  getStatus = () => this.status;
}

function defaultInvalidation(topic: string, data: any) {
  switch (topic) {
    case "node":
    case "node_discovered":
    case "node_removed":
      queryClient.invalidateQueries({ queryKey: ["nodes"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
      queryClient.invalidateQueries({ queryKey: ["topology"] });
      if (data?.id) queryClient.invalidateQueries({ queryKey: ["node", data.id] });
      break;
    case "discovery":
      queryClient.invalidateQueries({ queryKey: ["suggestions"] });
      queryClient.invalidateQueries({ queryKey: ["node", data?.node_id] });
      break;
    case "run":
      queryClient.invalidateQueries({ queryKey: ["runs"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
      if (data?.id) queryClient.setQueryData(["run", data.id], (old: any) => (old ? { ...old, ...data } : old));
      break;
    case "capture":
      queryClient.invalidateQueries({ queryKey: ["captures"] });
      break;
    case "integration":
      queryClient.invalidateQueries({ queryKey: ["integrations"] });
      queryClient.invalidateQueries({ queryKey: ["topology"] });
      break;
  }
}

export const events = new EventStream();

export function useEvent(topic: string, handler: Handler) {
  const ref = useRef(handler);
  ref.current = handler;
  useEffect(() => events.on(topic, (d) => ref.current(d)), [topic]);
}

export function useEventStatus() {
  return useSyncExternalStore(events.subscribeStatus, events.getStatus);
}
