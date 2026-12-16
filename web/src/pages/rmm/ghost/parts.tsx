// Small pieces shared by the Ghost Shell panels.
import { Badge, HelpTip } from "@/components/ui";

/** Next to a panel's heading when the device's policy lets this workspace look but not change. */
export function ReadOnlyBadge() {
  return (
    <span className="inline-flex items-center gap-1">
      <Badge>Read only</Badge>
      <HelpTip label="Why read only?">
        The device's policy lets workspaces look here but not make changes. Its Ghost Shell section sets which panels can change things.
      </HelpTip>
    </span>
  );
}
