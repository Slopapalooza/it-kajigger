// What's new: shown once to each technician after the server is updated to a release with new features
// (lib/whatsNew.ts), and on request from the account menu.
import { useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Sparkles } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router";
import { Badge, Button, Modal } from "@/components/ui";
import { api } from "@/lib/api";
import { useAuthStatus, type AuthStatus } from "@/lib/scope";
import { compareVersions, parseVersion, unseenReleases, visibleReleases, type WhatsNewRelease } from "@/lib/whatsNew";

const localKey = (userID: number) => `kj.whatsNew.seen.${userID}`;

/** The later of two versions; either may be missing. */
function later(a: string | undefined, b: string | undefined): string | undefined {
  const pa = parseVersion(a), pb = parseVersion(b);
  if (!pa) return pb ? b : undefined;
  if (!pb) return a;
  return compareVersions(pa, pb) >= 0 ? a : b;
}

/** `open` shows the recent releases on request. Without it, the releases the technician has not seen show once. */
export default function WhatsNew({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { data } = useAuthStatus();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [dismissed, setDismissed] = useState(false);
  const user = data?.user;
  if (!user) return null;
  const isAdmin = user.role === "admin";
  // The account's preference, or this browser's note when saving the preference failed.
  const seen = later(user.preferences?.whats_new_seen, localStorage.getItem(localKey(user.id)) ?? undefined);
  const unseen = dismissed ? [] : unseenReleases(data.version, seen, isAdmin);
  const releases: WhatsNewRelease[] = open ? visibleReleases(isAdmin).slice(0, 3) : unseen;
  if (releases.length === 0) return null;

  const close = () => {
    if (unseen.length > 0 && data.version) {
      const version = data.version;
      setDismissed(true);
      localStorage.setItem(localKey(user.id), version);
      qc.setQueryData<AuthStatus>(["auth-status"], (s) =>
        s?.user ? { ...s, user: { ...s.user, preferences: { ...s.user.preferences, whats_new_seen: version } } } : s,
      );
      api.patch("/me", { preferences: { whats_new_seen: version } }).catch(() => {});
    }
    if (open) onClose();
  };

  return (
    <Modal
      open
      onClose={close}
      title={
        <span className="flex items-center gap-2">
          <Sparkles className="size-4 text-brand-600" />
          What's new in IT-Kajigger
        </span>
      }
      description={!open && data.version ? `This server now runs ${data.version}.` : undefined}
      footer={<Button variant="primary" onClick={close}>Got it</Button>}
    >
      <div className="space-y-5">
        {releases.map((r) => (
          <section key={r.version}>
            {releases.length > 1 && <h3 className="mb-2 text-xs font-semibold tracking-wide text-ink-500 uppercase">Version {r.version}</h3>}
            <ul className="space-y-3.5">
              {r.items.map((item) => (
                <li key={item.title} className="flex gap-3">
                  <span className="mt-[7px] size-1.5 shrink-0 rounded-full bg-brand-500" />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <span className="text-sm font-medium text-ink-900">{item.title}</span>
                      {item.admin && <Badge tone="brand">Administrators</Badge>}
                    </div>
                    <p className="mt-0.5 text-[13px] leading-relaxed text-ink-600">{item.body}</p>
                    {item.to && (
                      <button
                        type="button"
                        className="mt-1 inline-flex items-center gap-1 text-[13px] font-medium text-brand-700 hover:underline"
                        onClick={() => {
                          close();
                          navigate(item.to!);
                        }}
                      >
                        {item.link ?? "Open"}
                        <ArrowRight className="size-3.5" />
                      </button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </Modal>
  );
}
