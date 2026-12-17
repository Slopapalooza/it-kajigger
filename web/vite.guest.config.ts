import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";

// The guest page of remote access (src/guest): what someone outside the company opens from a guest link. It is its own
// small build, served by the Go server under /guest/ with a strict Content-Security-Policy, and shares nothing with the
// technician app but the theme. `npm run build` runs it after the main build, which empties server/web/dist.
//
// `npm run dev:guest` serves it on :5174 and proxies its API to KAJIGGER_API (as `npm run dev` does).
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, import.meta.dirname, "KAJIGGER_");
  const api = env.KAJIGGER_API || "http://localhost:8080";
  return {
    root: path.resolve(import.meta.dirname, "guest"),
    envDir: import.meta.dirname,
    publicDir: false,
    base: "/guest/",
    plugins: [react(), tailwindcss()],
    resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
    build: {
      outDir: path.resolve(import.meta.dirname, "../server/web/dist/guest"),
      emptyOutDir: true,
      // The policy allows scripts from this server only: nothing inline.
      modulePreload: { polyfill: false },
    },
    server: { port: 5174, proxy: { "/guest/v1": api } },
  };
});
