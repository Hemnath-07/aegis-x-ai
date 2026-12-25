import type { Metadata } from "next";
import "./globals.css";
import { ThemeProvider } from "@/components/ThemeProvider";

export const metadata: Metadata = {
  title: "AegisXAI — Dual-XAI Real-Time NIDS & Autonomous SOC",
  description:
    "Dual-XAI (TreeSHAP + LIME) Real-Time Network Intrusion Detection, Zero-Day Defense & Autonomous SOC Response System",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <body className="min-h-screen font-sans antialiased">
        <ThemeProvider>{children}</ThemeProvider>
      </body>
    </html>
  );
}
