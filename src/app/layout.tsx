import type { Metadata } from "next";
import "@openuidev/react-ui/styles/index.css";
import "./globals.css";

export const metadata: Metadata = {
  title: "Reconburn — the recon war room that burns the chat",
  description:
    "Type a domain. Reconburn runs a live recon pass (DNS, subdomains, HTTP, TLS, ports) and the answer renders as a war-room screen built with OpenUI.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
