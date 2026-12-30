// Demo build only (`vite build --mode demo`): main.tsx imports this file dynamically behind `import.meta.env.MODE ===
// "demo"`, so the normal production build has no chunk for it and none of the fixture data. It replaces `fetch` for
// `/api/v1/...` with the fake API in server.ts before the app renders, so the first requests already see it.

import { DemoError, dispatch } from "./server";
import { register as registerCore } from "./data/core";
import { register as registerDashboard } from "./data/dashboard";
import { register as registerHealth } from "./data/health";
import { register as registerServerBackups } from "./data/serverBackups";
import { register as registerGhost } from "./data/ghost";
import { register as registerRmm } from "./data/rmm";
import { register as registerPsa } from "./data/psa";
import { register as registerBilling } from "./data/billing";
import { register as registerNetbox } from "./data/netbox";
import { register as registerJit } from "./data/jit";
import { register as registerMisc } from "./data/misc";
import { register as registerSoftware } from "./data/software";
import { register as registerFields } from "./data/fields";
import { register as registerAdmin } from "./data/admin";
import { register as registerLibrary } from "./data/library";
import { register as registerConfigurations } from "./data/configurations";
import { register as registerCompliance } from "./data/compliance";
import { register as registerPolicyTemplates } from "./data/policyTemplates";
import { register as registerClientExport } from "./data/clientExport";

export function installDemo() {
  // Order matters only where patterns overlap: the first registered route that matches answers.
  registerCore();
  registerDashboard();
  registerHealth();
  registerServerBackups();
  registerFields();
  registerGhost();
  registerSoftware();
  registerLibrary();
  registerConfigurations();
  registerCompliance();
  registerPolicyTemplates();
  registerRmm();
  registerPsa();
  registerClientExport();
  registerBilling();
  registerNetbox();
  registerJit();
  registerMisc();
  registerAdmin();

  const real = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url, window.location.origin);
    if (url.origin !== window.location.origin || !url.pathname.startsWith("/api/v1/")) return real(input, init);
    const path = url.pathname.slice("/api/v1".length);
    const method = (init?.method ?? "GET").toUpperCase();
    let body: unknown = null;
    if (typeof init?.body === "string") {
      try {
        body = JSON.parse(init.body);
      } catch {
        body = null;
      }
    } else if (init?.body instanceof Blob) {
      body = init.body; // a Ghost Shell upload's file, or a chunk of a file library upload
    } else if (init?.body instanceof FormData) {
      body = init.body; // an upload form (the credential import reads only its text fields)
    }
    const answer = async () => {
      // A short wait, so loading states look the way they do against a real server.
      await new Promise((r) => setTimeout(r, 60 + Math.random() * 90));
      const headers = { "Content-Type": "application/json", Date: new Date().toUTCString() };
      try {
        // A route may answer later (the Ghost Shell terminal waits for output), so the answer is awaited.
        const out = await dispatch(method, path, url.searchParams, body);
        if (out instanceof Response) return out; // a file download
        return new Response(out === undefined ? "" : JSON.stringify(out), { status: 200, headers });
      } catch (e) {
        if (e instanceof DemoError) return new Response(JSON.stringify({ error: e.error, code: e.code, fields: e.fields }), { status: e.status, headers });
        console.error(`[demo] ${method} ${path} failed`, e);
        return new Response(JSON.stringify({ error: "The demo could not answer this request." }), { status: 500, headers });
      }
    };
    const signal = init?.signal;
    if (!signal) return answer();
    // Like a real request, an aborted one rejects at once (the terminal aborts its long poll when the panel closes).
    return new Promise<Response>((resolve, reject) => {
      const abort = () => reject(new DOMException("The request was aborted.", "AbortError"));
      if (signal.aborted) return abort();
      signal.addEventListener("abort", abort, { once: true });
      answer().then(resolve, reject);
    });
  };
}
