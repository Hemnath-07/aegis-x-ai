import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatNumber(n: number | undefined | null, decimals = 1): string {
  if (n === undefined || n === null || Number.isNaN(n)) return "0";
  return n.toLocaleString(undefined, {
    minimumFractionDigits: 0,
    maximumFractionDigits: decimals,
  });
}

export function getThreatBadgeClasses(label: string): string {
  switch (label) {
    case "BENIGN":
      return "bg-emerald-500/15 text-emerald-500 border-emerald-500/30";
    case "DDoS":
      return "bg-rose-500/15 text-rose-500 border-rose-500/30";
    case "PortScan":
      return "bg-amber-500/15 text-amber-500 border-amber-500/30";
    case "BruteForce":
      return "bg-orange-500/15 text-orange-500 border-orange-500/30";
    case "Botnet":
      return "bg-purple-500/15 text-purple-500 border-purple-500/30";
    case "WebAttack":
      return "bg-pink-500/15 text-pink-500 border-pink-500/30";
    case "Zero-Day Anomaly":
      return "bg-fuchsia-500/20 text-fuchsia-400 border-fuchsia-500/40 animate-pulse";
    default:
      return "bg-slate-500/15 text-slate-400 border-slate-500/30";
  }
}

export function getSeverityBadgeClasses(severity: string): string {
  switch (severity) {
    case "CRITICAL":
      return "bg-rose-600/20 text-rose-400 border-rose-500/40";
    case "HIGH":
      return "bg-orange-500/20 text-orange-400 border-orange-500/40";
    case "MEDIUM":
      return "bg-amber-500/20 text-amber-400 border-amber-500/40";
    default:
      return "bg-emerald-500/15 text-emerald-400 border-emerald-500/30";
  }
}
