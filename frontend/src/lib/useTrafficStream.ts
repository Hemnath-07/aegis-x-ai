"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { aegisApi, getWsBaseUrl, isServerlessMode } from "./api";
import type { FlowEvent, StreamStatus } from "./types";

export interface TimeSeriesPoint {
  time: string;
  benign: number;
  attack: number;
  zeroDay: number;
  latencyMs: number;
}

const DEFAULT_STATUS: StreamStatus = {
  state: "RUNNING",
  speed: 1,
  scenario: "Mixed Realistic Traffic",
  available_scenarios: [
    "Mixed Realistic Traffic",
    "Normal Traffic",
    "DDoS Flood",
    "Stealth PortScan",
    "Brute Force Burst",
    "Zero-Day Novel Probe",
    "Custom CSV Replay",
  ],
  custom_queue_remaining: 0,
  custom_filename: null,
  kpis: {
    flows_analyzed: 0,
    malicious_count: 0,
    malicious_ratio: 0,
    active_threats: 0,
    zero_day_count: 0,
    avg_inference_ms: 0,
  },
  class_counts: {
    BENIGN: 0,
    DDoS: 0,
    PortScan: 0,
    BruteForce: 0,
    Botnet: 0,
    WebAttack: 0,
    "Zero-Day Anomaly": 0,
  },
};

export function useTrafficStream(maxFlows = 100) {
  const [connected, setConnected] = useState(false);
  const [streamMode, setStreamMode] = useState<"websocket" | "serverless">("websocket");
  const [flows, setFlows] = useState<FlowEvent[]>([]);
  const [status, setStatus] = useState<StreamStatus>(DEFAULT_STATUS);
  const [timeline, setTimeline] = useState<TimeSeriesPoint[]>([]);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const statusRef = useRef<StreamStatus>(DEFAULT_STATUS);

  useEffect(() => {
    statusRef.current = status;
  }, [status]);

  const pushTimelinePoint = useCallback((flow: FlowEvent) => {
    const labelTime = new Date(flow.timestamp).toLocaleTimeString([], {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    const isZero = flow.is_zero_day;
    const isBenign = flow.predicted_label === "BENIGN" && !isZero;

    setTimeline((prev) => {
      const last = prev[prev.length - 1];
      if (last && last.time === labelTime) {
        const updated = [...prev];
        updated[updated.length - 1] = {
          ...last,
          benign: last.benign + (isBenign ? 1 : 0),
          attack: last.attack + (!isBenign && !isZero ? 1 : 0),
          zeroDay: last.zeroDay + (isZero ? 1 : 0),
          latencyMs: Number(((last.latencyMs + flow.inference_ms) / 2).toFixed(2)),
        };
        return updated;
      }
      const next = [
        ...prev,
        {
          time: labelTime,
          benign: isBenign ? 1 : 0,
          attack: !isBenign && !isZero ? 1 : 0,
          zeroDay: isZero ? 1 : 0,
          latencyMs: Number(flow.inference_ms.toFixed(2)),
        },
      ];
      return next.slice(-30);
    });
  }, []);

  useEffect(() => {
    let unmounted = false;
    const serverless = isServerlessMode();
    const wsBase = getWsBaseUrl();

    if (serverless || !wsBase) {
      setStreamMode("serverless");
      let timer: ReturnType<typeof setTimeout> | null = null;

      const pollTick = async () => {
        if (unmounted) return;
        try {
          if (statusRef.current.state === "RUNNING") {
            const res = await aegisApi.streamTick();
            if (unmounted) return;
            setConnected(true);
            if (res.status) setStatus(res.status);
            if (res.flow) {
              setFlows((prev) => [res.flow!, ...prev].slice(0, maxFlows));
              pushTimelinePoint(res.flow);
            }
          } else {
            setConnected(true);
          }
        } catch {
          if (!unmounted) setConnected(false);
        }

        if (!unmounted) {
          const speed = Math.max(1, statusRef.current.speed || 1);
          timer = setTimeout(pollTick, Math.round(1150 / speed));
        }
      };

      void pollTick();
      return () => {
        unmounted = true;
        if (timer) clearTimeout(timer);
      };
    }

    setStreamMode("websocket");

    const connect = () => {
      if (unmounted) return;
      try {
        const ws = new WebSocket(`${wsBase}/ws/traffic`);
        wsRef.current = ws;

        ws.onopen = () => {
          if (!unmounted) setConnected(true);
        };

        ws.onmessage = (event) => {
          if (unmounted) return;
          try {
            const msg = JSON.parse(event.data);
            if (msg.type === "snapshot") {
              const recent: FlowEvent[] = msg.recent_flows || [];
              setFlows(recent.slice(0, maxFlows));
              if (msg.status) setStatus(msg.status);
              const pts: TimeSeriesPoint[] = [];
              [...recent]
                .reverse()
                .slice(-30)
                .forEach((f) => {
                  const t = new Date(f.timestamp).toLocaleTimeString([], {
                    hour12: false,
                    hour: "2-digit",
                    minute: "2-digit",
                    second: "2-digit",
                  });
                  const isZero = f.is_zero_day;
                  const isBenign = f.predicted_label === "BENIGN" && !isZero;
                  const existing = pts[pts.length - 1];
                  if (existing && existing.time === t) {
                    existing.benign += isBenign ? 1 : 0;
                    existing.attack += !isBenign && !isZero ? 1 : 0;
                    existing.zeroDay += isZero ? 1 : 0;
                  } else {
                    pts.push({
                      time: t,
                      benign: isBenign ? 1 : 0,
                      attack: !isBenign && !isZero ? 1 : 0,
                      zeroDay: isZero ? 1 : 0,
                      latencyMs: Number(f.inference_ms.toFixed(2)),
                    });
                  }
                });
              if (pts.length > 0) setTimeline(pts);
            } else if (msg.type === "flow_event") {
              const flow: FlowEvent = msg.flow;
              setFlows((prev) => [flow, ...prev].slice(0, maxFlows));
              pushTimelinePoint(flow);
              if (msg.status) setStatus(msg.status);
            } else if (msg.type === "status_update") {
              if (msg.status) {
                setStatus(msg.status);
                if (
                  msg.status.state === "STOPPED" &&
                  msg.status.kpis?.flows_analyzed === 0
                ) {
                  setFlows([]);
                  setTimeline([]);
                }
              }
            }
          } catch {
            // ignore malformed frame
          }
        };

        ws.onclose = () => {
          if (unmounted) return;
          setConnected(false);
          reconnectTimer.current = setTimeout(connect, 2000);
        };

        ws.onerror = () => {
          ws.close();
        };
      } catch {
        reconnectTimer.current = setTimeout(connect, 2500);
      }
    };

    connect();
    return () => {
      unmounted = true;
      if (reconnectTimer.current) clearTimeout(reconnectTimer.current);
      if (wsRef.current) wsRef.current.close();
    };
  }, [maxFlows, pushTimelinePoint]);

  const sendControl = useCallback(
    (payload: { action?: string; speed?: number; scenario?: string }) => {
      if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
        wsRef.current.send(JSON.stringify({ type: "control", ...payload }));
      }
    },
    []
  );

  return {
    connected,
    streamMode,
    flows,
    status,
    setStatus,
    timeline,
    sendControl,
    resetLocalStream: () => {
      setFlows([]);
      setTimeline([]);
    },
  };
}
