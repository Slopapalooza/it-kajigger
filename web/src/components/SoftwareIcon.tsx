// The small icon to the left of a software title: the program's own Windows icon when the agent sent one, otherwise
// the product's logo when we recognize it, otherwise a generic application icon. Decorative only, since the title
// always sits beside it. See docs/software-icons.md.
import { AppWindow } from "lucide-react";
import { useState, type ReactNode } from "react";
import { useBrandIcon } from "@/lib/software-icons";
import { cx } from "./ui";

type IconProps = {
  name: string;
  publisher?: string | null;
  packageId?: string | null;
  /** SHA-256 of the program's own icon, from the software inventory. */
  iconHash?: string | null;
  className?: string;
};

export function SoftwareIcon({ iconHash, ...rest }: IconProps) {
  // Icons are immutable by hash, so one that failed to load stays failed for this element.
  const [failed, setFailed] = useState<string | null>(null);
  if (iconHash && failed !== iconHash) {
    return (
      <img
        src={`/api/v1/rmm/software-icons/${iconHash}`}
        alt=""
        aria-hidden
        loading="lazy"
        decoding="async"
        draggable={false}
        onError={() => setFailed(iconHash)}
        className={cx("size-4 shrink-0 object-contain", rest.className)}
      />
    );
  }
  return <BrandIcon {...rest} />;
}

function BrandIcon({ name, publisher, packageId, className }: Omit<IconProps, "iconHash">) {
  const icon = useBrandIcon(name, publisher, packageId);
  if (!icon) return <AppWindow aria-hidden strokeWidth={1.75} className={cx("size-4 shrink-0 text-ink-400", className)} />;
  return (
    <svg aria-hidden viewBox="0 0 24 24" fill={icon.color} className={cx("size-4 shrink-0", className)}>
      <path d={icon.path} />
    </svg>
  );
}

/** A software title with its icon on the left. */
export function SoftwareName({ name, publisher, packageId, iconHash, className, children }: IconProps & {
  /** What to show instead of the plain name, such as a name with a second line under it. */
  children?: ReactNode;
}) {
  return (
    <span className={cx("inline-flex min-w-0 items-center gap-2", className)}>
      <SoftwareIcon name={name} publisher={publisher} packageId={packageId} iconHash={iconHash} />
      {children ?? <span className="min-w-0">{name}</span>}
    </span>
  );
}

/** The four-pane window mark, for Windows (OS) updates beside third-party software. */
export function WindowsLogo({ className }: { className?: string }) {
  return (
    <svg aria-hidden viewBox="0 0 16 16" className={cx("size-4 shrink-0", className)}>
      <rect x="1" y="1" width="6.6" height="6.6" fill="#0078d4" />
      <rect x="8.4" y="1" width="6.6" height="6.6" fill="#0078d4" />
      <rect x="1" y="8.4" width="6.6" height="6.6" fill="#0078d4" />
      <rect x="8.4" y="8.4" width="6.6" height="6.6" fill="#0078d4" />
    </svg>
  );
}

/** An update's icon: the Windows mark for an OS update, the program's icon for a third-party one. */
export function UpdateIcon({ kind, title, packageId, iconHash, className }: { kind: string; title: string; packageId?: string | null; iconHash?: string | null; className?: string }) {
  return kind === "os" ? <WindowsLogo className={className} /> : <SoftwareIcon name={title} packageId={packageId} iconHash={iconHash} className={className} />;
}
