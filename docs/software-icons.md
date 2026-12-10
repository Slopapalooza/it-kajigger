# Software icons

Software lists (a device's Software tab, Software inventory, the Chocolatey package list and picker, a policy's
managed packages, and software updates under Patching) show a small icon to the left of each title, chosen in this order:

1. **The program's own Windows icon**, when the device's agent sent one (registry programs on agents with the
   `software_icons` capability). This covers Microsoft, Adobe, and nearly everything else.
2. **The product's logo** from the bundled set below, when we recognize the title (and always for Chocolatey
   packages, which have no Windows icon).
3. **A generic application icon** for everything else.

## Program icons from the agent

The agent draws the icon Windows itself shows for each program (the uninstall key's `DisplayIcon`, or Windows Installer's `ProductIcon` for MSI installs) at 32 x 32
pixels and reports its SHA-256 with the software inventory; the server asks for the icons it has not seen and
stores each one once for the whole server. Nothing is bundled in this repository, so these raise no licensing
question here: each server shows icons taken from its own customers' machines. The protocol, the agent's safety
rules for reading `DisplayIcon` (it runs as SYSTEM), and the server's checks are in `docs/agent-protocol.md`
section 2.4. The UI loads icons from `GET /api/v1/rmm/software-icons/{hash}`; a technician limited to some clients
gets only icons seen on those clients' devices.

The fleet-wide Software inventory shows the icon most devices report for each title.

## Where the logos come from, and why

The logos are a hand-picked subset of [Simple Icons](https://simpleicons.org), drawn as single-color SVG paths in
the brand's color. We chose it because:

- **The license fits a public AGPL repository.** Simple Icons releases its SVG data under CC0-1.0. Some icons in
  that collection carry their own license; `web/scripts/software-icons.mjs` refuses any icon whose license is not
  CC0, MIT, Apache-2.0, BSD-3-Clause, or Unlicense, so share-alike, non-commercial, attribution-required, and
  custom-licensed logos (GIMP, Inkscape, Git, Webex, PHP, Rust, Vivaldi, and others) cannot slip in.
- **Trademark owners have had their say.** A logo is still its owner's trademark whatever the license on the
  drawing. Simple Icons removes brands whose owners object, which is why Microsoft, Adobe, Oracle Java, Slack, and
  a few others are not available. We use the logos only nominatively, beside the product's own name, to identify
  software installed on a customer's computers, in their brand color and without modification, and the README
  says they imply no endorsement.
- **It is small.** About 125 logos come to about 55 KB compressed, in their own code-split chunk that loads only
  when a page lists software.

Logos that are only a wide wordmark (Zoom, VMware, Samsung, Lenovo, Intel, and the like) are left out, because
they cannot be read at 16 pixels. Brand colors too light to see on a white row are darkened, keeping their hue.

Microsoft, Adobe, and the other brands Simple Icons cannot carry are covered by the program icons above; on a
device whose agent predates `software_icons`, they get the generic icon.

## How titles are matched

`web/src/lib/software-icons/rules.json` lists rules in priority order. Each rule names an icon and up to three
case-insensitive regular expressions:

- `n`: the program name, such as `^google chrome\b`.
- `p`: the publisher. With `n`, a reported publisher must also match (a program with no publisher matches on
  name alone). Without `n`, the rule covers every program from that publisher (such as Dell or HP tools).
- `c`: the Chocolatey package ID, so packages match even before they are installed.

The first matching rule wins, so specific names come before publisher-wide rules. Lookups are memoized by
name, publisher, and package ID, so a long list costs one pass over the rules per distinct title.

## Adding or updating icons

1. Add a rule to `rules.json` with a slug from [simpleicons.org](https://simpleicons.org).
2. Regenerate the data from a pinned Simple Icons release:

   ```sh
   cd web
   npm pack simple-icons@16.39.0
   mkdir -p /tmp/si && tar xzf simple-icons-16.39.0.tgz -C /tmp/si
   node scripts/software-icons.mjs /tmp/si/package
   ```

   The script checks every slug exists, checks its license, checks every pattern compiles, and rewrites
   `web/src/lib/software-icons/icons.gen.ts` (never edit that file by hand).
3. Check the logo reads at 16 pixels, and check the brand's guidelines (linked from its Simple Icons page).
