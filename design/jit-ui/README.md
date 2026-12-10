# Admin Access (itkj-jit-ui) restyle

The proposal to give `agent/crates/jit-ui` the Windows 11 Fluent design (approved: option (a), the brand violet as the
accent, Mica on the title bar only, verb buttons, and the tray crown colored by state), and screenshots of the same windows before and after the change.

| File | What it is |
|---|---|
| `mockups.html` | The proposal itself: before and after, every surface in light, dark and high contrast, the critique, design tokens, options, effort, open questions. Open it in a browser on Windows 11 so Segoe UI Variable and Segoe Fluent Icons are there. |
| `mockups.png` | The same page as one image (rendered with Edge on Windows 11). |
| `before/unavailable-message.png` | The "not available" message before the change, as it opens without a broker. |
| `before/*.png` | The windows before the change, filled with the preview build's sample data: `ready`, `running`, `waiting` and `unverified` status windows, `list` (My requests), `tasks` (approved tasks), `tech` (Technician Mode), `form` (request form), `confirm` (the question before Run now). |
| `after/*.png` | The same windows after the change (light), plus `denied`, `notice` (the not-available message), and `override` (a file name with a right-to-left override in it, shown escaped). |
| `after/dark/*.png` | A selection in the dark app mode. |
| `after/tray-lights.png` | The notification icon's lights at 48 and 16 px, on light and dark taskbars: amber (the product), green, sky, red, and gray offline. |

The screenshots come from a preview build (`cargo build -p kajigger-jit-ui --features preview`, then
`itkj-jit-ui.exe preview <scene>`), which answers from sample data and never talks to a broker; see the crate README.
In `before/`, the boxes labeled LRI, FSI and PDI around path parts are the direction isolates the old code put
around each segment, which the GDI controls draw as boxes. Paths now use invisible left-to-right marks instead
(`after/running.png`), and a bidi control that is really in a name is shown escaped (`after/override.png`).

## The decision in short

- Keep Win32 and the standard controls. Draw the cards, borders, status glyphs and button faces the Fluent way, through
  `WM_CTLCOLOR*`, `NM_CUSTOMDRAW` and parent painting. Set the DWM attributes for rounded corners, the dark title bar
  and a Mica title bar.
- Mica goes on the title bar only. Standard controls draw with GDI, which cannot draw on Mica correctly, so the
  content sits on the solid layer color that Windows uses where Mica is off.
- Status tones come from the brand kit's lights:
  - gray: waiting or closed;
  - amber: your move, running, raised rights, or a warning (violet is the brand and never a status);
  - green: ended;
  - red: alert only;
  - sky: Technician Mode.
- With a high contrast theme on, all custom drawing is off.
- WinUI 3 and XAML Islands were weighed and rejected: they need a large runtime, would break the System32-only DLL
  rule, and Rust has no supported XAML tooling.
