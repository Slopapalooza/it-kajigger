import { Pencil } from "lucide-react";
import { Button } from "@/components/ui";

/** The pencil in a ticket sidebar card header that switches the card to editing. */
export function EditLink({ onClick, label }: { onClick: () => void; label: string }) {
  return <Button size="sm" variant="ghost" icon={Pencil} aria-label={label} onClick={onClick} />;
}
