"use client";

import React, { createContext, useContext, useEffect, useState } from "react";

export type ThemeMode = "dark" | "light";
export type CyberAccent = "emerald" | "cyan" | "crimson" | "amber";

export const ACCENT_THEMES: {
  id: CyberAccent;
  label: string;
  swatch: string;
}[] = [
  { id: "emerald", label: "Emerald Matrix", swatch: "#10b981" },
  { id: "cyan", label: "Cyber Cyan", swatch: "#06b6d4" },
  { id: "crimson", label: "Crimson Ops", swatch: "#f43f5e" },
  { id: "amber", label: "Amber Alert", swatch: "#f59e0b" },
];

interface ThemeContextValue {
  mode: ThemeMode;
  accent: CyberAccent;
  setMode: (m: ThemeMode) => void;
  setAccent: (a: CyberAccent) => void;
}

const ThemeContext = createContext<ThemeContextValue>({
  mode: "dark",
  accent: "emerald",
  setMode: () => {},
  setAccent: () => {},
});

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [mode, setModeState] = useState<ThemeMode>("dark");
  const [accent, setAccentState] = useState<CyberAccent>("emerald");

  useEffect(() => {
    const savedMode = (localStorage.getItem("aegis_mode") as ThemeMode) || "dark";
    const savedAccent = (localStorage.getItem("aegis_accent") as CyberAccent) || "emerald";
    setModeState(savedMode);
    setAccentState(savedAccent);
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    if (mode === "dark") {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
    root.setAttribute("data-accent", accent);
    localStorage.setItem("aegis_mode", mode);
    localStorage.setItem("aegis_accent", accent);
  }, [mode, accent]);

  return (
    <ThemeContext.Provider
      value={{
        mode,
        accent,
        setMode: setModeState,
        setAccent: setAccentState,
      }}
    >
      {children}
    </ThemeContext.Provider>
  );
}

export function useThemeSettings() {
  return useContext(ThemeContext);
}
