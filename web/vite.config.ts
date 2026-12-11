import { defineConfig, loadEnv, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { copyFileSync } from "node:fs";
import path from "node:path";

// The production build is embedded into the Go server (server/web/dist).
// The dev server proxies API and agent traffic to KAJIGGER_API (set it in web/.env.local to use a remote server).
//
// `--mode demo` builds the browser-only demo for GitHub Pages instead (docs/demo.md): fictional data, no server,
// served from the site root at itkajigger.com (KAJIGGER_DEMO_BASE sets another path), written to web/demo-dist.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, import.meta.dirname, "KAJIGGER_");
  const api = env.KAJIGGER_API || "http://localhost:8080";
  const demo = mode === "demo";
  return {
    base: demo ? env.KAJIGGER_DEMO_BASE || "/" : "/",
    plugins: [react(), tailwindcss(), ...(demo ? [spaFallback()] : [])],
    resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
    build: demo
      ? { outDir: "demo-dist", emptyOutDir: true, chunkSizeWarningLimit: 1500 }
      : { outDir: "../server/web/dist", emptyOutDir: true, chunkSizeWarningLimit: 1500 },
    server: {
      port: 5173,
      // The demo answers the API in the browser: nothing to proxy.
      proxy: demo ? undefined : {
        "/api": api,
        "/agent": { target: api, ws: true },
      },
    },
  };
});

/**
 * GitHub Pages serves 404.html for any path it has no file for. A copy of index.html there lets the router open deep
 * links such as /c/1/devices/5 (the page loads with status 404, which browsers display normally).
 */
function spaFallback(): Plugin {
  let outDir = "";
  return {
    name: "kajigger-demo-spa-fallback",
    apply: "build",
    configResolved(c) {
      outDir = path.resolve(c.root, c.build.outDir);
    },
    closeBundle() {
      copyFileSync(path.join(outDir, "index.html"), path.join(outDir, "404.html"));
    },
  };
}
