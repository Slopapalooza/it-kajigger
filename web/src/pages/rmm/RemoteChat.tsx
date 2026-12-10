// The chat of a remote session, as the device's ITKJ Remote module reported it: a button with the message count
// that opens the conversation in a drawer.
import { useQuery } from "@tanstack/react-query";
import { MessageSquare } from "lucide-react";
import { useState } from "react";
import { Button, cx, Drawer, ErrorNote, Loading, Tooltip } from "@/components/ui";
import { fmtDateTime } from "@/lib/format";
import { clockTime, getRemoteChat, isSessionOpen, shortDateTime, type RemoteChatMessage, type RemoteSession } from "./remote";

type ChatSession = Pick<RemoteSession, "id" | "status" | "device_name" | "user_name" | "created_at" | "chat_count">;

/** "Chat · 3" for a session with messages; nothing for one without. */
export function RemoteChatButton({ session }: { session: ChatSession }) {
  const [open, setOpen] = useState(false);
  if (!session.chat_count) return null;
  return (
    <>
      <Tooltip content="Read the chat of this session">
        <Button size="sm" variant="ghost" icon={MessageSquare} onClick={() => setOpen(true)}>
          <span className="tabular-nums">{session.chat_count.toLocaleString()}</span>
        </Button>
      </Tooltip>
      {open && <RemoteChatDrawer session={session} onClose={() => setOpen(false)} />}
    </>
  );
}

export function RemoteChatDrawer({ session, onClose }: { session: ChatSession; onClose: () => void }) {
  const live = isSessionOpen(session.status);
  const { data, error, isLoading } = useQuery({
    queryKey: ["rmm-remote-session-chat", session.id],
    queryFn: () => getRemoteChat(session.id),
    refetchInterval: live ? 5000 : false,
  });
  const messages = data?.items ?? [];
  return (
    <Drawer
      open
      onClose={onClose}
      width="max-w-lg"
      title="Chat"
      subtitle={[session.device_name, session.user_name, shortDateTime(session.created_at)].filter(Boolean).join(" · ")}
    >
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : messages.length === 0 ? (
        <p className="py-8 text-center text-[13px] text-ink-500">
          {live ? "No messages yet. New ones show here as they are sent." : "Nothing was said in this session."}
        </p>
      ) : (
        <ol className="space-y-1">
          {messages.map((m, i) => <ChatLine key={m.id} message={m} previous={messages[i - 1]} sessionStart={session.created_at} />)}
        </ol>
      )}
      <p className="mt-5 border-t border-ink-100 pt-3 text-[12px] leading-snug text-ink-500">
        The device reports each message as it is sent or received, so this is the conversation as the person at the device saw it.
        {live && " It updates while the session is open."}
      </p>
    </Drawer>
  );
}

function ChatLine({ message: m, previous, sessionStart }: { message: RemoteChatMessage; previous?: RemoteChatMessage; sessionStart: string }) {
  const mine = m.sender === "technician";
  const who = m.sender_name || (mine ? "Technician" : "User at the device");
  const newSpeaker = !previous || previous.sender !== m.sender || previous.sender_name !== m.sender_name;
  return (
    <li className={cx("flex flex-col", mine ? "items-end" : "items-start", newSpeaker && previous && "pt-2")}>
      {newSpeaker && (
        <span className="mb-0.5 px-1 text-[11.5px] font-medium text-ink-500">
          {who}
          {!mine && <span className="font-normal"> (at the device)</span>}
        </span>
      )}
      <div
        className={cx(
          "max-w-[85%] rounded-2xl px-3 py-1.5 text-[13.5px] leading-snug break-words whitespace-pre-wrap",
          mine ? "rounded-br-md bg-brand-600 text-white" : "rounded-bl-md bg-ink-100 text-ink-900",
        )}
      >
        {m.body}
        <Tooltip content={fmtDateTime(m.sent_at)}>
          <span className={cx("ml-2 inline-block align-baseline text-[10.5px] tabular-nums", mine ? "text-white/70" : "text-ink-500")}>
            {clockTime(m.sent_at, sessionStart)}
          </span>
        </Tooltip>
      </div>
    </li>
  );
}
