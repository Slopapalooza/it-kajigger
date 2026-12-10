import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";

// The production build is embedded into the Go server (server/web/dist).
// The dev server proxies API and agent traffic to KAJIGGER_API (set it in web/.env.local to use a remote server).
export default defineConfig(({ mode }) => {
  const api = loadEnv(mode, import.meta.dirname, "KAJIGGER_").KAJIGGER_API || "http://localhost:8080";
  return {
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
  build: { outDir: "../server/web/dist", emptyOutDir: true, chunkSizeWarningLimit: 1500 },
  server: {
    port: 5173,
    proxy: {
      "/api": api,
      "/agent": { target: api, ws: true },
    },
  },
  };
});
