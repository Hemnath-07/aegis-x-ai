"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  BarChart3,
  BellRing,
  FlaskConical,
  Moon,
  Settings,
  ShieldAlert,
  Sun,
} from "lucide-react";
import { ACCENT_THEMES, useThemeSettings } from "./ThemeProvider";
import { cn } from "@/lib/utils";

const NAV_ITEMS = [
  { href: "/", label: "SOC Command", icon: Activity },
  { href: "/simulator", label: "What-If Simulator", icon: FlaskConical },
  { href: "/analytics", label: "Model & XAI Benchmarks", icon: BarChart3 },
  { href: "/alerts", label: "Alert History & Feedback", icon: BellRing },
];

export function TopNav({
  wsConnected,
  streamMode = "websocket",
  activeClassifier = "XGBoost + IsoForest",
}: {
  wsConnected?: boolean;
  streamMode?: "websocket" | "serverless";
  activeClassifier?: string;
}) {
  const pathname = usePathname();
  const { mode, accent, setMode, setAccent } = useThemeSettings();
  const [openSettings, setOpenSettings] = useState(false);

  return (
    <header className="sticky top-0 z-40 border-b bg-card/85 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1600px] items-center justify-between gap-4 px-4 py-3 sm:px-6">
        {/* Brand */}
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary/15 text-primary ring-1 ring-primary/30">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-base font-bold tracking-tight">AegisXAI</span>
              <span className="hidden rounded-full border border-primary/30 bg-primary/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-primary sm:inline-block">
                Dual-XAI SOC
              </span>
            </div>
            <p className="hidden text-[11px] text-muted-foreground md:block">
              Real-Time Intrusion Detection & Zero-Day Defense
            </p>
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="flex items-center gap-1 overflow-x-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "flex items-center gap-1.5 whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium transition-colors sm:text-sm",
                  active
                    ? "bg-primary/15 text-primary ring-1 ring-primary/30"
                    : "text-muted-foreground hover:bg-muted hover:text-foreground"
                )}
              >
                <Icon className="h-4 w-4" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        {/* Status & Theme Settings */}
        <div className="relative flex items-center gap-2.5">
          {wsConnected !== undefined && (
            <div
              className={cn(
                "hidden items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium lg:flex",
                wsConnected
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-500"
                  : "border-amber-500/30 bg-amber-500/10 text-amber-500"
              )}
            >
              <span
                className={cn(
                  "h-2 w-2 rounded-full",
                  wsConnected ? "bg-emerald-500 animate-pulse" : "bg-amber-500"
                )}
              />
              {wsConnected
                ? streamMode === "serverless"
                  ? "Vercel Live"
                  : "WS Live"
                : "Reconnecting"}
            </div>
          )}

          <span className="hidden rounded-md border bg-muted/60 px-2.5 py-1 font-mono text-[11px] text-muted-foreground xl:inline-block">
            {activeClassifier}
          </span>

          <button
            type="button"
            onClick={() => setOpenSettings((v) => !v)}
            aria-label="Theme & Accent Settings"
            className="flex h-8 w-8 items-center justify-center rounded-md border bg-background text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            <Settings className="h-4 w-4" />
          </button>

          {openSettings && (
            <div className="absolute right-0 top-11 z-50 w-64 rounded-xl border bg-popover p-4 text-popover-foreground shadow-xl">
              <div className="mb-3 flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Appearance
                </span>
                <button
                  type="button"
                  onClick={() => setOpenSettings(false)}
                  className="text-xs text-muted-foreground hover:text-foreground"
                >
                  Close
                </button>
              </div>

              <div className="mb-4 grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setMode("dark")}
                  className={cn(
                    "flex items-center justify-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium",
                    mode === "dark"
                      ? "border-primary bg-primary/15 text-primary"
                      : "hover:bg-muted"
                  )}
                >
                  <Moon className="h-3.5 w-3.5" />
                  Dark
                </button>
                <button
                  type="button"
                  onClick={() => setMode("light")}
                  className={cn(
                    "flex items-center justify-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium",
                    mode === "light"
                      ? "border-primary bg-primary/15 text-primary"
                      : "hover:bg-muted"
                  )}
                >
                  <Sun className="h-3.5 w-3.5" />
                  Light
                </button>
              </div>

              <span className="mb-2 block text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Cyber Accent
              </span>
              <div className="space-y-1.5">
                {ACCENT_THEMES.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setAccent(t.id)}
                    className={cn(
                      "flex w-full items-center justify-between rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors",
                      accent === t.id
                        ? "border-primary bg-primary/10 text-foreground"
                        : "border-transparent hover:bg-muted"
                    )}
                  >
                    <span className="flex items-center gap-2">
                      <span
                        className="h-3 w-3 rounded-full"
                        style={{ backgroundColor: t.swatch }}
                      />
                      {t.label}
                    </span>
                    {accent === t.id && (
                      <span className="text-[10px] font-bold text-primary">ACTIVE</span>
                    )}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
