import "./globals.css";
import "@xyflow/react/dist/style.css";
import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Agent Black Box",
  description: "Causal security investigation for autonomous AI agents"
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
