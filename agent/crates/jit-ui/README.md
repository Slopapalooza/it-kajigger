# itkj-jit-ui: the Admin Access window

`itkj-jit-ui.exe` is the per-session part of JIT admin (`docs/jit-admin.md`). It runs as the signed-in standard
user and talks only to the broker's UI pipe (`\\.\pipe\itkj-jit`, contract section 3.1). It never decides
authorization: it shows the state, deadlines, and messages the broker returns, and sends only what the user chose.

## How it runs

| Command line | What it does |
| --- | --- |
| `itkj-jit-ui.exe` | The resident instance, one per session (mutex `Local\ITKJJitUi`): the "Admin Access" notification icon, the Technician Mode hotkey, and notifications driven by `wait_events`. Started from `HKLM\...\Run` and by the broker. |
| `itkj-jit-ui.exe request "<path>"` | The request form for one `.exe` or `.msi` (the Explorer context menu runs this). Works with no resident instance; when one is running, it hands the new request to it and exits, so one process shows the request. |
| anything else | Exits with code 2 and shows nothing. |

The icon's menu has "Request administrator access..." (file picker, then the form), "My requests", "Run an approved
task...", "Technician Mode" (only when the broker turns it on), and "About".

Where the native route is on, the resident also reads the request list every 15 seconds and tells the user what
changed, as after a reconnect. The broker sends no `request_updated` for native requests, so without this a native
lease that starts, runs and ends would only be noticed at the next reconnect.

Each instance logs what it did to `%LOCALAPPDATA%\ITKJ\JIT\Logs\jit-ui.log`: start, the broker link, each event
received, each notification handed to Windows or held back (with the reason and Windows' notification state), and
each window opened. The log holds identifiers and states only, never file names, program names, reasons, tickets,
arguments or notification text. At 512 KiB it is renamed to `jit-ui.log.1`, replacing the older one.

## What the user sees

- **Request form**: file name and path, arguments (sent exactly as typed, because the approval is bound to them), a
  reason (required when the broker says so), an optional ticket number, and the tenant's request text.
- **Request status**: the persistent request ID (selectable, so it can be read out to the help desk), the state in
  words, how many times it was asked (repeated requests join the existing one; the broker decides), and Cancel.
- **Approved**: "Run now", then a question (Run now or Not now, default Not now). Nothing starts until the user chooses Run now; an
  approval is never acted on later by itself. After Run now, the window says it is getting ready to start until the
  server's go-ahead arrives.
- **Timers**: each one names what ends: the request ("Request expires at 2:30 PM (12 minutes left)"), the approval
  ("Approval expires at ..."), or the running access ("Ends at ..."). When a timer runs out, the text says what
  happens next, never that access was removed.
- **Asked from a Windows prompt** (contract 2, when the broker reports `features.native_uac`): About explains More
  choices, then Request access from IT, that the choice appears only when the asking program is the active window,
  and that Yes is two Tab presses further on once Show more details is open. The status window says where the
  request came from. It never says the program was checked: a native prompt is `displayed` at most, because the
  prompt cannot show which file Windows starts (gate review rerun R2). Names and paths from the prompt are labeled
  "(as shown by Windows)".
  - The prompt waits for an answer after Yes (`native_wait_s`, 100 seconds by default, at most 105). After that the
    request is "Still with IT". The broker counts the wait; the UI shows no number for it.
  - An approval that arrives while the prompt is open says "getting it ready" until the prompt has it, then
    "continue in the Windows prompt: choose Yes if it asks" (the prompt may continue by itself).
  - An approval that arrives after the prompt closed says "start the program again"; the next prompt uses it.
  - Running native access shows what Windows did with the approval, and the cleanup of the temporary account after
    it ends.
- **Hand-off** (fallback only, contract 11.9): a `native_handoff` event opens the request form with no program
  chosen and a line saying why. The user chooses the file; the request carries the hand-off attempt when the event
  names one, and works the same without it. A hand-off never clears a file already chosen in an open form.
- **How access ended**: after the end, the reason stays visible (a program that was closed, a sign-in that
  failed). Where nothing ran, the window and the notification say so. An approval used without a confirmed start
  says it may have run.
- **Access not confirmed ended**: a warning that opens the window; the user is told IT has been informed.
- **User-confirmation rules**: a confirmation (Start or Not now, default Not now) before `confirm` is sent.
- **Declined**: the technician's note and when the user may ask again.
- **Running access**: a small window in the lower right with the company, computer, program, access class, and a
  countdown, plus "End access". Closing the window or a notification never ends access; only End access does. When
  the countdown reaches zero the window says access is being removed, not that it was (contract section 9). A
  countdown, once known, stays when a later answer leaves the deadline out, and an older answer never replaces a
  newer state from an event.
- **Technician session** (a technician signed in with a temporary `itkjjit_` account): the resident instance in that
  session opens the running-access window for it at startup (request kind `login`), with the countdown, warnings,
  and End access. Closed windows stay closed until the next sign-in.
- **Approved tasks**: a list of catalog items grouped by category (Applications, Software installs, Settings
  changes, Tasks, Diagnostics, then Other for items without one). A "Category" drop-down above the list shows all
  items or one category; with all shown, each row starts with its category, so screen readers read it too. Each
  parameter is a drop-down of the choices policy allows. There is no
  free-text parameter field, and the UI sends only a choice from the list it was given.
  - Every drop-down opens on a prompt such as "Choose DNS servers", not a value, even when it has only one choice. A
    settings change must name what it applies.
  - Run (and Launch in Technician Mode) stays disabled until every setting has a value, so an empty or default value
    is never sent.
- **Technician Mode**: the hotkey (default `Ctrl+Alt+Shift+F12`) sends `techmode_request` and says "A technician has
  been asked; this alone gives no access". While active: technician name, countdown, scope, the palette, End access,
  and a "waiting for technician confirmation" line for each launch the technician still has to confirm. An item with
  settings shows one drop-down per setting, as in the approved-tasks window, and the picks are sent as `params`.
  The palette is grouped by category the same way.
  Launch asks first (Start or Not now, default Not now). End access uses the lease Technician Mode names; without one, the window
  asks the user to have the technician end it from the portal. The shared desktop convenience mode is labeled as such.
- **No broker**: "Admin Access is not available on this computer right now", with the support contact from the
  broker's branding, or from the agent's public status file when the broker cannot be asked. Never an error dump.

## Safety rules the code follows

- Text from the broker (branding, notes, names, file version strings) is plain text: control characters and
  zero-width characters are removed, every field is length-limited, and it is shown only in controls that draw text
  (`SS_NOPREFIX` labels, read-only edits, dialogs). Nothing is rendered as markup or a link. Bidirectional controls
  (embeddings, overrides, isolates, and the LRM, RLM and ALM marks) are never applied: they are shown escaped, so a
  file named `Invoice<U+202E>fdp.exe` reads `Invoice[U+202E]fdp.exe`, not `Invoiceexe.pdf`.
- Every file path, file name, or command line reads left to right (`text::path`): a left-to-right mark (U+200E)
  opens and closes it and sits on each side of every run of separators (`\`, `/`, `:`, space). Two right-to-left
  folders in a row (Persian, Arabic, Hebrew) therefore stay in path order, and nothing spills into the sentence
  around the path. The mark is invisible in every Windows text renderer; the isolates (U+2066 ... U+2069) would be
  the modern choice, but the GDI controls draw them as boxes. Notifications keep only the marks `text::path` wrote.
- A call that gets no answer in time is shown as "No answer was received in time. Nothing was approved by this." It
  never counts as a yes. Each call has a deadline; a stuck broker cannot freeze the window thread, and at most 8 calls
  can be outstanding.
- The pipe client opens the pipe for identification only and refuses a server outside session 0, so a program that
  squats the pipe name gets nothing.
- Actions are decided from the current request state when the button is pressed, not from what the button said when
  it was drawn.
- Enter never starts or ends anything: in windows with Run now, Launch, Run, or End access, the default button is
  Close, those buttons start with focus elsewhere, and a double-click in a list does not run an item. Every start or
  end asks first, with the answer that does nothing (Not now) as the default.
- After a broker restart or any failed poll, the event feed starts over (`hello`, a fresh baseline, the request list,
  Technician Mode status) and notifies the changes it finds by comparing with what it knew; the pause between
  attempts grows to a minute while attempts keep failing.
- Notifications are never late or stacked:
  - Each batch of events is applied first, then at most one notification is shown. A notification about a request
    or Technician Mode that has moved on is dropped, so "Run now" never appears for a request that already ran,
    ended, or was canceled.
  - Notifications are sent with `NIF_REALTIME`, so Windows drops one it cannot show right away (the user is away,
    another is on screen, quiet hours) instead of queuing it for later.
  - A notification still on screen is taken down once what it is about moves on.
  - A general notice (such as "settings updated", sent once per policy revision) is shown at most once in 10
    minutes, and never over a request notification in the same batch. The broker's general "Administrator access
    ends in N seconds" notice is shown only while some access still runs.
  - Nothing is shown while the session is locked or disconnected (Windows would queue it and show it all at once
    later). The icon is removed meanwhile, which also drops any notification Windows still holds. Once the session
    is back, the icon returns and the UI reads the broker state again. It then shows at most one notification about
    what changed meanwhile, and only if it still applies. A UI started while the session is locked waits the same
    way.
  - The lock and connect messages are not trusted alone. Right before every notification, the UI asks Windows for
    the session's live state. If the session is disconnected or locked, nothing is handed to Windows. When the UI
    only then notices a return, it shows nothing itself and lets the re-read pick the one notification. Going away
    and coming back both cancel any notification Windows still holds for the icon. A failed registration for
    session messages (too early at sign-in) is retried.
- Notifications are shown under the AppUserModelID `ITKJ.JitAccess`. The broker's installer registers its display
  name and icon under `HKLM\SOFTWARE\Classes\AppUserModelId\ITKJ.JitAccess`; without that registration, Windows shows
  the ID itself. This is cosmetic and not part of any repair check.
- When `hello` answers `replace: true`, the UI is out of date after an update. It exits at once without notices,
  removes its icon, and releases its single-instance mutex, so the broker can start the installed UI in the session.
  A copy that finds the mutex taken leaves quietly. A `request` copy that gets `replace` also leaves without a window.
- `WM_COPYDATA` from a `request` instance carries only a request ID (checked to be a UUID); the broker decides whether
  the user may see it. The resident answers TRUE only when it queued the request to be shown; otherwise the
  `request` instance shows it itself.
- The hotkey must have at least two modifiers including Ctrl or Alt; at most one Technician Mode request per 10
  seconds is sent from it.
- Imports load from System32 only (`/DEPENDENTLOADFLAG:0x800`), so a DLL planted beside a copy of the program in
  Downloads is not loaded.

## Look

The windows follow the Windows 11 look with standard Win32 controls: the light or dark app mode is read from the
user's settings and followed when it changes, and the title bar uses the system backdrop
(`DWMWA_SYSTEMBACKDROP_TYPE`) with rounded corners. The accent is the brand violet, not the Windows accent color, so
the windows read as IT's tool and no accent a user picked can look like a status; high contrast uses the theme's
own colors. Each window has cards for its parts, a status glyph and color from the brand kit's lights (gray waiting,
amber when the user's answer is needed, rights are raised, or something needs attention, green ended, sky a
technician, red only when access could not be confirmed ended or the request failed), a large time left, and a
footer with its buttons. The type ramp starts from
the Windows message font and the Windows text size setting; Segoe UI Variable is used where Windows has it and the
message font is Segoe UI. The status and Technician Mode windows size themselves to what they show (`layout.rs`).
Questions and notices are themed dialogs (`dialog.rs`) with verb buttons ("Run now", "Not now"); the safe one is the
default. Colors and glyphs are in `theme.rs`.

The notification icon's crown is the status light (`model::tray_state`): amber, the product's own color, while
nothing is settled yet, the user's answer is needed, or rights are raised; green when nothing needs the user; sky
while Technician Mode or a technician's sign-in runs; red for a day after access could not be confirmed ended; and
the kit's gray gizmo with closed eyes while Admin Access is not available. The tooltip says the same in words, so the
color is never the only sign. The build script embeds these as icon resources 2 to 5 next to the program icon (1).

Everything is drawn with documented messages on standard controls (`WM_CTLCOLOR*`, `NM_CUSTOMDRAW` on push buttons,
an owner-drawn list box that keeps its strings, and the window's own `WM_PAINT` for cards and bars). No new DLLs:
`dwmapi.dll` and `uxtheme.dll` come from System32, and the fonts ship with Windows.

## Accessibility

Keyboard only: every window works like a dialog (Tab, Enter, Esc, Alt mnemonics on labels). Screen readers: every
field has a label before it, status text is in read-only edits that can be tabbed to, and state is always in words.
Buttons stay push buttons (MSAA role push button, default action Press), text stays text, and lists keep their row
strings. Questions and notices are real dialogs, so screen readers read their text when they open; Enter, Esc and
the close box answer no. Focus shows as a ring when the keyboard is used.
Per-monitor DPI (v2 manifest, layout rescaled on `WM_DPICHANGED`) and the Windows text size setting are followed. In
a high contrast theme the custom drawing is off: controls draw themselves in the theme's colors. No status relies on
color alone.

## Contract fields this UI relies on

- `hello.features.reason_required`: marks the reason field required.
- `cooldown_until` on a request: shown as "You can ask again after 2:40 PM" on a declined request. Without it, a
  `cooldown` reason code shows "You can ask again later".
- `TechModeView.lease_id` for End access in Technician Mode.
- `params` on `techmode_launch`: the picked choices for a palette item with settings.
- `category` on catalog and palette items. Until `CatalogItemView` has the field, it is read from the answer's
  JSON by `item_id` (`broker::categories`); a missing or unknown one is "Other".
- `more` on an answer cut to fit the 64 KiB frame. Events: the feed asks again from the last event it got (also
  for its starting point, so old events are not shown as new). Request lists: requests left out are kept as known.
  Approved tasks: the window says not every item fits.
- Request kind `login` (a technician session) with `lease_id` and `deadline`.
- Request kind `other` (an unknown kind from a newer broker): shown neutrally as "Name: ..." with the access class
  "Administrator access", and no file path. The broker still decides everything about it.
- Contract 2 request fields: `route`, `approval_expires_at`, `next_action`, `decision`, `attempt`, `disposal`,
  `exchange`, and `evidence_class` decide the phase the user sees (`model::phase`). `jit-common` reads a value this UI
  does not know as absent, so one new value from a newer broker cannot make a whole request list unreadable. A
  missing value falls back to what the state alone says.
- `attempt_id` on a `native_handoff` event: sent back as `request_app.handoff_attempt`. An ID that does not look like
  one is ignored, and the form works the same without it.
- `workload` on a request: "Program run: ...". Only `ended` says the program finished; with `no_process` the window
  says whether it finished is not known.
- The support contact comes from `hello.branding`; when the broker is down the UI falls back to the agent's
  `public\status.json`.

## Build and test

```powershell
cargo build --release -j 3 -p kajigger-jit-ui
```

```powershell
cargo test -j 3 -p kajigger-jit-ui
```

The wording and rules (the phase of every state, which buttons each phase offers, every reason code's text,
notifications, timers, catalog parameters, hotkey parsing, text cleaning) are in `model.rs` and `text.rs` and are unit
tested, as are the layouts (`layout.rs`) and the colors (`theme.rs`). The Win32 layer (`app.rs`, `wnd.rs`,
`dialog.rs`) is exercised by running the program.

To look at the windows without a broker, build with the `preview` feature and open one window filled with sample
data. A preview build never opens the broker's pipe, so it must never be shipped; release builds leave the feature
off. `ITKJ_PREVIEW_THEME=dark` (or `light`) shows the other app mode without changing Windows.

```powershell
cargo build -j 3 -p kajigger-jit-ui --features preview
```

```powershell
.	arget\debug\itkj-jit-ui.exe preview ready
```

Scenes: `ready`, `running`, `waiting`, `denied`, `unverified`, `list`, `tasks`, `tech`, `form`, `confirm`, `notice`.
