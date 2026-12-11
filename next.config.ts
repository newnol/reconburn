import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // The recon engine opens raw TCP sockets to the target. Node runtime only.
  serverExternalPackages: ["openai"],
  // Self-contained server for the Docker image: node server.js with no node_modules.
  output: "standalone",
};

export default nextConfig;
