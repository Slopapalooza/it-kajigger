# IT-Kajigger brand kit

**The idea:** one violet gizmo. What it wears says which product it is, and the color of what it wears is the
status light. The three dots in the name are the same lights: healthy, attention, alert.

See [board/kit-overview.png](board/kit-overview.png) for everything on one page, or open
[board/presentation.html](board/presentation.html) for the logo in use.

## Which file to use

| Where | File |
|---|---|
| App header, README, documents | `logo/it-kajigger-horizontal.svg` |
| The same, on a dark background | `logo/it-kajigger-horizontal-on-dark.svg` |
| Square spaces (avatar, splash screen) | `logo/it-kajigger-stacked.svg` or `logo/itkj-symbol.svg` |
| One color only (print, engraving) | any file ending `-black` or `-white` |
| Name without the gizmo | `logo/it-kajigger-wordmark.svg` |
| Browser tab and installed web app | everything in `icons/web/` |
| Windows executables and the tray | `icons/windows/*.ico` |
| Anything else that needs a bitmap | `icons/png/` and `logo/png/` |

Use the `-small` drawing at 32 px and below. It has a bigger light and bigger eyes. The `.ico` files already
switch drawings by size.

## Products

| Product | Wears | Light | Icon | Lockup |
|---|---|---|---|---|
| ITKJ Endpoint Agent | antenna | green | `products/itkj-agent.svg` | `products/itkj-agent-lockup.svg` |
| ITKJ Remote | call-center headset (with microphone) | sky | `products/itkj-remote.svg` | `products/itkj-remote-lockup.svg` |
| ITKJ JIT Admin | crown | amber | `products/itkj-jit.svg` | `products/itkj-jit-lockup.svg` |

To add a product, keep the violet body and the eyes, give it one piece of gear, and color the gear with one
light. Never red.

## Status lights

The Endpoint Agent's antenna light is the device's status. Files are in `products/states/` and
`icons/windows/`.

| Light | Meaning |
|---|---|
| Green | Healthy |
| Amber | Needs attention, or admin rights are raised |
| Red | Alert. Nothing else is ever red. |
| Sky | A technician is connected |
| Gray body, eyes closed | Offline |

Violet is the brand and never a status.

## Color

| Name | HEX | RGB | Use |
|---|---|---|---|
| Violet | `#6B4EFF` | 107, 78, 255 | Brand, every gizmo body |
| Night | `#1B1640` | 27, 22, 64 | Text, dark backgrounds |
| Green | `#2FD27A` | 47, 210, 122 | Healthy |
| Sky | `#5CC8FF` | 92, 200, 255 | In session |
| Amber | `#FFC83D` | 255, 200, 61 | Attention, elevated |
| Red | `#FF5A5A` | 255, 90, 90 | Alert only |
| Gray | `#8792AA` | 135, 146, 170 | Offline |

Violet on white and white on violet both pass WCAG AA for text (5.0:1). The lights are for shapes, not text.
There are no print values (CMYK or Pantone) yet; a printer should match from the HEX values.

The violet scale the UI uses (`--color-brand-*` in `web/src/app.css`):

`50 #F3F1FF` · `100 #E9E5FF` · `200 #D5CEFF` · `300 #B7A9FF` · `400 #9480FF` · `500 #7C63FF` · `600 #6B4EFF` ·
`700 #5637E0` · `800 #452DB4` · `900 #38278F`

## Type

The wordmark and the product names are drawn, not typed, so no font or font license is involved. Use the files;
don't retype the name in another font and call it the logo. UI text stays in Inter, as the app already uses.

## Space and size

- **Clear space:** leave at least one antenna light (its full width) empty on every side.
- **Smallest sizes:** horizontal logo 140 px wide, stacked 96 px wide, symbol 16 px.

## Don't

Stretch it, rotate it, recolor the body, add shadows or outlines, move the parts of a lockup, or use a light
color for decoration.

## Rebuilding the files

Every SVG is generated from the numbers in [source/build.py](source/build.py). Run it from the repository root:

```
python design/brand/source/build.py
```

Add `--tools <folder>` to also render the PNG, ICO, and web icon files. That folder must hold `render_png.py`
and `export_variants.py` from the logo-design plugin, and Python needs Pillow.

The one-page overview is drawn from those files by a second script. Run it after the build:

```
python design/brand/source/kit_overview.py <folder>/render_png.py
```

## Where the app uses it

| Place | Files |
|---|---|
| Browser tab, sidebar, and sign-in page | `web/public/favicon.svg`, `favicon.ico`, `apple-touch-icon.png`, `logo.svg`, `logo-on-dark.svg` (copies of files in this kit) |
| UI colors | `--color-brand-*` in `web/src/app.css`; the Stripe payment form color in `web/src/lib/stripe.ts` and `web/src/pages/billing/PayPage.tsx` |
| Tray helper and admin access UI icons | `agent/build-support/gizmo_icon.rs`, drawn at build time by each crate's `build.rs` |
| ITKJ Remote and ITKJ Remote Viewer icons | `remote/client/assets/` (`make_icons.py`, `icon.svg`, `logo-header.svg`) and patch 0013 in `remote/client/patches/` |

`gizmo_icon.rs` and `make_icons.py` repeat the gizmo's numbers from `source/build.py`. After a change to the kit:
change those two files to match, copy the rebuilt files into `web/public/` and `remote/client/assets/` again, and
rebuild patch 0013 (see "Icons" in `remote/client/README.md`).

## Not done yet

- **ITKJ Remote has not been rebuilt.** Patch 0013 carries the new icons and the patch series applies cleanly, but
  no host or viewer build has been made with it, and the `itkj` branch of the fork still has the old icon commit.
- **The tray light is always green.** The attention, alert, and offline icons exist in this kit, but the tray
  helper does not switch between them.
- **No trademark search.** Do one before the repository goes public.
- **Outlines overlap.** Strokes are expanded to shapes, but touching shapes are not merged into one contour. That
  is fine on screens and in print; a vinyl cutter or embroidery shop will want them united in a vector editor.
- **White versions are not thinned.** White on dark looks slightly heavier than dark on white.
- **Ghost Shell has no icon in this family yet.** There is only an early sketch, in the brand options removed
  after commit `82c52e6f` ([`design/brand-options/round-2/`](https://github.com/Slopapalooza/it-kajigger/tree/82c52e6ffedb41bdd67ce1025a476ce3fb5a4c87/design/brand-options/round-2)).
