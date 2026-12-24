// Why third-party updates are at a standstill, above the lists of updates: a saved Chocolatey license or source password
// that the server cannot read. Windows updates do not depend on it.
import { useQuery } from "@tanstack/react-query";
import { TriangleAlert } from "lucide-react";
import { Link } from "react-router";
import { api } from "@/lib/api";
import { useIsAdmin } from "@/lib/scope";
import { Banner } from "./parts";

/** Which saved value the server cannot read, and where to enter it again; null when it can read them all. */
export function useChocoProblem(): string | null {
  const { data } = useQuery({
    queryKey: ["rmm-choco-business"], refetchInterval: 60_000,
    queryFn: () => api.get<{ problem?: string | null }>("/rmm/choco/business"),
  });
  return data?.problem || null;
}

export function ChocoProblem() {
  const admin = useIsAdmin();
  const problem = useChocoProblem();
  if (!problem) return null;
  return (
    <Banner tone="yellow" icon={TriangleAlert} action={admin && <Link to="/admin/packages" className="font-medium underline">Open Chocolatey packages</Link>}>
      Third-party updates are not being checked or installed: {problem}. The ones listed are from earlier scans. Windows updates are not affected.
    </Banner>
  );
}
