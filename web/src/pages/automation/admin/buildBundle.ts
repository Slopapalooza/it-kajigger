import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";

/** A Windows build that comes with this server version; the server registers it when it starts. */
export type BundledBuild = { component: string; version: string; os: string; arch: string };
/** GET /rmm/build-bundle: the bundled builds, and whether administrators may upload builds of their own. */
export type BuildBundle = { uploads_allowed: boolean; builds: BundledBuild[] };

export function useBuildBundle() {
  return useQuery({ queryKey: ["rmm-build-bundle"], queryFn: () => api.get<BuildBundle>("/rmm/build-bundle"), staleTime: 5 * 60_000 });
}

/** The version of a component that comes with this server, if any. */
export function bundledVersion(bundle: BuildBundle | undefined, component: string): string | undefined {
  return bundle?.builds.find((b) => b.component === component)?.version;
}
