# TODO

Planned work that is not scheduled yet.

## ITKJ Remote Viewer: more than one IT-Kajigger server

Today the viewer works with one IT-Kajigger server: the one it was built for, or the first one a technician confirmed.
Links from any other server are refused until `ITKJ-Remote-Viewer.exe --forget-server` is run, so a technician who
works with two servers (for example a lab and production) has to switch back and forth.

Plan (viewer only; links already carry their server and key, so the IT-Kajigger server does not change):

1. Keep a list of servers (rendezvous address and key) instead of one. The server a viewer is set up for today moves
   into the list.
2. A link from a server on the list, with its key, opens as today.
3. A link naming a new server asks first, like the first-server question today, naming the servers already kept;
   No is the default. The server is kept only after it proves it holds the key (patches 0071, 0094).
4. A kept server with a different key is refused; the message names the command that forgets that one server.
5. A device ID typed by hand goes through the server whose link last opened that device; with no such link, through
   the only kept server; otherwise it is refused with "start the session from IT-Kajigger".
6. `--forget-server` forgets all servers, `--forget-server <server>` one. Both show their result in a window: the
   viewer is a windowed program, so text it prints never reaches the console.
7. At most 10 servers.
8. A viewer built for one server (`build.ps1 -PinRendezvous`) stays limited to that server.

Trade-off: a viewer that is already set up refuses links from unknown servers without asking today. After this
change it asks instead, the same question every new viewer already asks about its first server.

Work: `src/itkj.rs` and its callers in `src/client.rs`, unit tests (list, migration, each refusal, typed IDs), a new
client patch and README row, `remote/VERSION` 1.5.3-itkj.11; docs in `docs/remote-access.md` (viewer and security
sections) and `docs/api/rmm.md` (viewer paragraph); a GitHub Actions build; a test with one viewer and two servers;
ship in the next IT-Kajigger release.

## Ghost Shell printers: the signed-in user's printers, with status, queue, and job actions

The Printers panel lists only printers installed for the whole computer, because the agent runs as SYSTEM. Printers a
user mapped for themselves (`\\printserver\printer`) live in that user's profile and do not show, and when one is the
user's default printer, no default shows for that user at all.

Plan:

1. The tray, which runs as the signed-in user, lists that user's printers through Windows with the user's own
   sign-in: name, print server, status, and job count, and which one is the default.
2. The panel shows them with the computer's printers, marked with the user they belong to. Each signed-in user with a
   running tray adds their own.
3. The queue and the job actions (pause, resume, restart, cancel) for a user's printer run through that user's tray,
   with the same permits and audit as for the computer's printers.
4. Where no tray runs (the server policy turns it off, or it was closed), the agent still lists the user's printer
   connections from their loaded profile in the registry, without status, queue, or actions.
5. The agent itself never opens a `\\server\printer` connection: as SYSTEM, Windows would sign in to that server as
   the computer, which a relay attack can use against other servers (see `agent/crates/agent/src/ghost/printers.rs`).

Work: a tray request for printers and jobs and its message to the agent (`docs/agent-protocol.md`), the registry
fallback next to `defaults_by_user`, the Printers panel in the web UI, tests, a new agent and tray version, and a test
on a device with a mapped network printer.
