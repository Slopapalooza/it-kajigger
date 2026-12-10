// The server stamps the UI build into the page (a meta tag) and into every API response (X-Kajigger-Build). A tab
// opened before an upgrade keeps running the old code, because signing in and moving between pages never reload
// the page. Once a response names a different build, the next page change loads the new UI.

const loaded = document.querySelector<HTMLMetaElement>('meta[name="kajigger-build"]')?.content ?? "";
let newer = "";

export function noteBuild(res: Response) {
  const build = res.headers.get("X-Kajigger-Build");
  if (loaded && build && build !== loaded) newer = build;
}

/** Whether to reload the page to pick up a newer UI. Reloads once per build, so a mismatch that a reload cannot
 * fix (two servers on different versions behind one address) does not reload on every page change. */
export function shouldLoadNewBuild(): boolean {
  if (!newer) return false;
  try {
    if (sessionStorage.getItem("kj-loaded-build") === newer) return false;
    sessionStorage.setItem("kj-loaded-build", newer);
  } catch {
    // Storage blocked: reload anyway; the reloaded page matches the server in the normal case.
  }
  return true;
}
