// Pages that exist only in MSP mode. In single company mode they show why they are not there instead of failing
// (the server answers their requests with 404 "msp_only").
import { Building2 } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { useIsAdmin, useMode } from "@/lib/scope";
import { Button, EmptyState } from "./ui";

export function MspOnly({ children }: { children: ReactNode }) {
  const { single } = useMode();
  const admin = useIsAdmin();
  if (!single) return <>{children}</>;
  return (
    <EmptyState
      icon={Building2}
      title="Turned off in single company mode"
      action={admin ? <Link to="/admin/settings?tab=mode"><Button>Change the mode</Button></Link> : <Link to="/"><Button>Go to the dashboard</Button></Link>}
    >
      This server is set up for one organization's own IT, so client management, billing, and accounting are hidden.
      {!admin && " An administrator can switch to MSP mode to use them."}
    </EmptyState>
  );
}

/** A route element that exists only in MSP mode. */
export const msp = (element: ReactNode) => <MspOnly>{element}</MspOnly>;
