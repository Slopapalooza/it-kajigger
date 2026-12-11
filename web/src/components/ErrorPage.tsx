// The full-page error for internal pages: a page that crashed while drawing. Customer-facing pages never use it.
import { Component, type ReactNode } from "react";
import { useLocation } from "react-router";
import breakdownPicture from "@/assets/broken.webp";
import { BREAKDOWN_LINE, Button } from "@/components/ui";

export function ErrorPage({ detail }: { detail?: string }) {
  return (
    <div role="alert" className="flex flex-col items-center px-6 py-12 text-center">
      <img src={breakdownPicture} alt="" width={110} height={253} className="h-[253px] w-auto" />
      <p className="mt-6 max-w-md text-[17px] font-semibold leading-snug text-ink-900">{BREAKDOWN_LINE}</p>
      {detail && <p className="mt-3 max-w-lg font-mono text-[12px] text-ink-500">{detail}</p>}
      <div className="mt-6 flex gap-2">
        <Button onClick={() => window.location.reload()}>Reload</Button>
        <Button variant="ghost" onClick={() => window.location.assign(import.meta.env.BASE_URL)}>Go to the dashboard</Button>
      </div>
    </div>
  );
}

class Boundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    return this.state.error ? <ErrorPage detail={this.state.error.message} /> : this.props.children;
  }
}

/** Keeps a page that crashes while drawing from blanking the whole application; it resets when the address changes. */
export function PageBoundary({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  return <Boundary key={pathname}>{children}</Boundary>;
}
