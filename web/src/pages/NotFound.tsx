// The page for an address that matches no page.
import { Link } from "react-router";
import notFoundPicture from "@/assets/not-found.webp";
import { Button } from "@/components/ui";

export default function NotFound({ home }: { home: string }) {
  return (
    <div className="flex flex-col items-center px-6 py-12 text-center">
      <img
        src={notFoundPicture}
        alt=""
        width={280}
        height={254}
        className="h-auto w-[280px] max-w-full rounded-xl border border-ink-200 bg-white p-3 shadow-sm"
      />
      <h1 className="mt-6 text-2xl font-bold tracking-tight text-ink-900">GOOD NEWS!</h1>
      <p className="mt-2 max-w-md text-[15px] text-ink-700">The page you were looking for could not be found....</p>
      <p className="mt-1 max-w-md text-[15px] text-ink-500">Wait, that's not good news at all</p>
      <Link to={home} className="mt-6">
        <Button>Go to the dashboard</Button>
      </Link>
    </div>
  );
}
