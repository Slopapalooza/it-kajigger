# Building ITKJ Remote on Windows

How the Windows x64 builds of ITKJ Remote (a RustDesk fork) are produced, and how to repeat them. The steps and
versions follow upstream's own Windows x64 Flutter job in `.github/workflows/flutter-build.yml` (plus `bridge.yml`)
at the pinned commit. The patches that turn RustDesk into ITKJ Remote are in `remote/client/patches`; what they do
is described in `remote/client/README.md`.

| | |
|---|---|
| Upstream | `https://github.com/rustdesk/rustdesk` |
| Pinned commit | `104ef2a86505ba4988dd7dca040aa92de49ab139` (2026-11-27, version 1.5.3, file version `1.5.3+71`) |
| Submodule | `libs/hbb_common` at `450cc1d7b729cfa8d19b5a7527c9cc2fe54cf5eb` |
| Patch series | `remote/client/patches`, 104 patches |
| Verified | Unmodified upstream builds and starts. Both patched flavors build as written (no source fix was needed), install, and start on the build machine described below |

## Files

- `setup-toolchain.ps1` installs every tool on a fresh Windows 11 x64 machine. Safe to run again (a second run
  takes 9 seconds).
- `build.ps1` checks out the pinned commit, applies the patches, builds one flavor, and packs it into a single
  installer. Safe to run again; a second run only rebuilds what changed.

## Flavors

| `-Flavor` | Program | Output folder | Installer |
|---|---|---|---|
| `upstream` (default) | Unpatched RustDesk, `rustdesk.exe` | `C:\itkj\out\rustdesk` | `rustdesk-<version>-install.exe` |
| `host` | Module for managed devices, `ITKJ-Remote.exe` | `C:\itkj\out\ITKJ-Remote` | `ITKJ-Remote-<version>-install.exe` |
| `viewer` | Technician's program, `ITKJ-Remote-Viewer.exe` | `C:\itkj\out\ITKJ-Remote-Viewer` | `ITKJ-Remote-Viewer-<version>-install.exe` |
| `support` | ITKJ Remote Support, for remote support with a code, `ITKJ-Remote-Support.exe` | `C:\itkj\out\ITKJ-Remote-Support` | `ITKJ-Remote-Support-<version>.exe` (it never installs, so no `-install`) |

`host`, `viewer`, and `support` need `-PatchesDir`. The patched tree reads the flavor from the `ITKJ_FLAVOR` environment
variable in three places (cargo through `option_env!`, CMake, and `build.py`); `build.ps1` sets it, and sets
`ITKJ_SOURCE_URL` from `-SourceUrl`. One source tree serves all flavors, built one after the other:

- Cargo notices the changed variable and recompiles the `rustdesk` crate by itself.
- CMake reads the variable only when it configures, and the Release folder keeps old files. `build.ps1` therefore
  deletes `flutter\build` whenever the flavor or the patch set differs from the previous build, and fails if an
  executable of another flavor is found next to the new one.
- Each flavor has its own output folder, `<name>.build-info.json`, and installer.

## Quick start

From an elevated Windows PowerShell 5.1 prompt on the build machine:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\setup-toolchain.ps1      # once, about 20 minutes
# copy remote/client/patches/*.patch to C:\itkj\patches (byte for byte, for example with scp), then:
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Flavor host -PatchesDir C:\itkj\patches -Version 1.5.3-itkj.1
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Flavor viewer -PatchesDir C:\itkj\patches -Version 1.5.3-itkj.1
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Flavor support -PatchesDir C:\itkj\patches -Version 1.5.3-itkj.1
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1                # unmodified upstream, for comparison
```

The first build on a new machine takes about 50 minutes (most of it vcpkg and the first cargo build); each further
flavor takes 9 to 12 minutes.

`build.ps1` parameters:

| Parameter | Default | Meaning |
|---|---|---|
| `-Flavor` | `upstream` | `upstream`, `host`, `viewer`, or `support` (see above) |
| `-Commit` | the pinned commit above | Upstream commit to build |
| `-PatchesDir` | none | Folder of `*.patch` files, applied in name order with `git apply --whitespace=nowarn`. A subfolder `hbb_common` would hold patches for the `libs/hbb_common` submodule (there are none) |
| `-Version` | version in `Cargo.toml` | The release label, for example `1.5.3-itkj.2`: names the installer file and `build-info.json` and, for `host` and `viewer`, is compiled in as the version the program shows (`ITKJ_VERSION`; see "Version number"). Letters, digits, `.`, `-`, `+`, `_` only |
| `-SourceUrl` | none; required for `host` and `viewer` | Where the source of this build can be had (this repository, or your copy of it with your changes). AGPL-3.0: whoever installs the module or hands out the viewer conveys the program and must be able to point to its source. Shown on the viewer's About page and written to `NOTICE.txt` |
| `-PinRendezvous`, `-PinKey` | none | Viewer only, both or neither: the rendezvous server (`host` or `host:port`) and its public key the viewer is built for. It then refuses links naming another server or key. Without them the viewer is held to the server and key of the first session it opens (client patch 0022) |
| `-SourceDir` | `C:\src\rustdesk` | Checkout (cloned on first use) |
| `-OutputDir` | `C:\itkj\out\<program name>` | Finished program folder. The installer and `<program name>.build-info.json` are written next to it |
| `-Stages` | all | Any of `source`, `flutterpatch`, `vcpkg`, `bridge`, `build`, `package`, `installer`. With `powershell -File`, give several as one comma-separated value: `-Stages source,vcpkg` |
| `-Clean` | off | Delete `target` and `flutter\build` first, and reset the source tree. Use it for a release build |
| `-ForceSource`, `-ForceBridge` | off | Reset and patch the tree again, or regenerate the bridge files, even if nothing changed |
| `-SkipDrivers` | off | Leave out the virtual display and printer drivers that upstream downloads into the output. Always on for `viewer` (both drivers serve the controlled side) and `support` (it runs as the person and installs nothing) |

The source tree is reset (`git reset --hard`, `git clean -fd`) and patched only when the commit or the patch set
changes, so do not keep hand edits in it. Ignored build output (`target`, `flutter\build`) survives the reset. Take a
new patch series between builds, never during one.

The checkout on Windows has CRLF line endings (upstream's `.gitattributes` says `* text=auto`). The patches apply to
it unchanged, as long as the patch files themselves arrive byte for byte (`remote/client/patches/.gitattributes`
keeps git from converting them; `scp` does not convert).

### Running a long build over SSH

Processes started from an SSH session end with it. Start the build as a scheduled task in the signed-in user's
session and read its log instead:

```powershell
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c powershell -NoProfile -ExecutionPolicy Bypass -File C:\itkj\scripts\build.ps1 -Flavor host -PatchesDir C:\itkj\patches > C:\itkj\logs\build.log 2>&1'
$principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$env:USERNAME" -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -Priority 4 -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName itkj-build -Action $action -Principal $principal -Settings $settings -Force
Start-ScheduledTask -TaskName itkj-build
Get-Content C:\itkj\logs\build.log -Tail 20          # the last line is BUILD-OK on success
```

`-Priority 4` matters: scheduled tasks default to priority 7, which runs the compilers at below-normal priority.
The build machine has a helper that does this and records the exit code: `powershell -ExecutionPolicy Bypass -File
C:\itkj\run-job.ps1 -Name build -File C:\itkj\scripts\build.ps1 -Arguments '-Flavor host -PatchesDir
C:\itkj\patches'` (log `C:\itkj\logs\build.log`, exit code and seconds in `C:\itkj\logs\build.exit`).

## Toolchain

Installed by `setup-toolchain.ps1`. "Pinned by" says where the version comes from.

| Tool | Version installed | Pinned by | Where |
|---|---|---|---|
| Windows | 11 Pro 25H2, build 26200 | | |
| Git for Windows | 2.56.1 | latest from winget | `C:\Program Files\Git` |
| Python | 3.12.10, with the `brotli` package | latest 3.12 from winget (upstream uses 3.12 where it pins one) | `C:\Program Files\Python312` |
| Visual Studio Build Tools 2022 | 17.14.45, workload `VCTools` with recommended components, plus ATL | upstream builds on the `windows-2022` runner image | `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools` |
| MSVC toolset | 14.44.35207 (v143) | comes with the Build Tools | |
| Windows SDK | 10.0.26100.0 | comes with the Build Tools | |
| CMake | 3.31.6-msvc6 | comes with the Build Tools (Flutter uses it) | |
| Rust | 1.75.0 (`rustc 82e1608df`), profile minimal, `rustfmt` | workflow `SCITER_RUST_VERSION: "1.75"` | `C:\tools\rustup`, `C:\tools\cargo` |
| rustup | 1.29.3 | latest | |
| LLVM / Clang | 15.0.6 | workflow `LLVM_VERSION` | `C:\Program Files\LLVM` |
| vcpkg | commit `9e593bb18ea69cc5095e012465dcd675a822ed0d` (tool 2026-07-27) | workflow `VCPKG_COMMIT_ID`, also the baseline in `vcpkg.json` | `C:\vcpkg` |
| vcpkg triplet | `x64-windows-static` (host and target) | workflow matrix | |
| Flutter | 3.24.5 (Dart 3.5.4), engine replaced, framework patched | workflow `FLUTTER_VERSION` | `C:\tools\flutter` |
| RustDesk Flutter engine | `windows-x64-release.zip`, SHA-256 `ec8cabf36ee4ff24c8d98de25b00e70781eb03876265aee84d0fe554a110036e` (pinned: `-EngineSha256`) | workflow, release `main` of `rustdesk/engine` (a moving asset, see below) | copied over `bin\cache\artifacts\engine\windows-x64-release` |
| Flutter patch | `.github/patches/flutter_3.24.4_dropdown_menu_enableFilter.diff` from the source tree | workflow "Patch flutter" | applied by `build.ps1` |
| Flutter for the bridge | 3.22.3 (Dart 3.4.4), not on `PATH` | `bridge.yml` | `C:\tools\flutter-3.22.3` |
| flutter_rust_bridge_codegen | 1.80.1 with feature `uuid` | `bridge.yml` | `C:\tools\cargo\bin` |
| cargo-expand | 1.0.95 | `bridge.yml` | `C:\tools\cargo\bin` |

**Every download is checked.** Both scripts keep the SHA-256 of each file they download and stop when a file does
not match (the file is deleted first). The values were taken on 2026-11-28; the Flutter archives match the hashes
Flutter publishes in `releases_windows.json`, rustup-init the `.sha256` file published beside it, and the printer
driver upstream's `sha256sums`.

| File | SHA-256 | Script |
|---|---|---|
| `flutter_windows_3.24.5-stable.zip` | `b8a7485acd3c6fb23a76b7ac09f89e8d93d62fbff7147c6f5f8c5686d949eeac` | setup-toolchain.ps1 |
| `flutter_windows_3.22.3-stable.zip` | `fd7e3e4f4484a8608866bdb12d82051d34f525f80710e87ecae84f5104fc264d` | setup-toolchain.ps1 |
| `windows-x64-release.zip` (engine) | `ec8cabf36ee4ff24c8d98de25b00e70781eb03876265aee84d0fe554a110036e` | setup-toolchain.ps1 (`-EngineSha256`) |
| `LLVM-15.0.6-win64.exe` | `22e2f2c38be4c44db7a1e9da5e67de2a453c5b4be9cf91e139592a63877ac0a2` | setup-toolchain.ps1 |
| `rustup-init.exe` 1.28.2 (from `static.rust-lang.org/rustup/archive/1.28.2/`) | `88d8258dcf6ae4f7a80c7d1088e1f36fa7025a1cfd1343731b4ee6f385121fc0` | setup-toolchain.ps1 (`-RustupVersion`) |
| `usbmmidd_v2.zip` | `629b51e9944762bae73948171c65d09a79595cf4c771a82ebc003fbba5b24f51` | build.ps1 |
| `rustdesk_printer_driver_v4-1.4.zip` | `c4cf4d3b48c4d9079b243edc43bb1db03b076282bc259c9f49883e9db20fa8b5` | build.ps1 |
| `printer_driver_adapter.zip` | `e90e5d52c8807b4c6293c78a52479338715e0bf396b1b34802777b8c452e6781` | build.ps1 |

Not pinned by hash, and why: the Visual Studio bootstrapper (`aka.ms/vs/17/release/vs_BuildTools.exe` always serves
the current one) is accepted only with a valid Authenticode signature by Microsoft, and it checks the components it
downloads; Git and Python come from winget, which checks its manifests' hashes; vcpkg is a pinned commit; cargo
installs use `--locked` and crates.io's checksums; Flutter packages come from `pubspec.lock`, which carries their
hashes. To move to a new version of a pinned file, download it, check it, and add its hash to the script.

vcpkg dependencies, built from `vcpkg.json` and the overlay ports in `res/vcpkg`: aom, libjpeg-turbo, opus, libvpx,
libyuv, mfx-dispatch, and ffmpeg with the amf, nvcodec, and qsv features (ffnvcodec 12.1.14.0, amd-amf 1.4.35).
vcpkg downloads its own 7-Zip, PowerShell 7, MSYS2, NASM, and similar helpers.

Machine-wide environment variables set by the setup script: `CARGO_HOME`, `RUSTUP_HOME`, `VCPKG_ROOT`,
`VCPKG_DEFAULT_BINARY_CACHE` (`C:\tools\vcpkg-cache`), `VCPKG_DISABLE_METRICS`, `LLVM_PATH`, `LIBCLANG_PATH`,
`PUB_CACHE` (`C:\tools\pub-cache`), `FLUTTER_SUPPRESS_ANALYTICS`, `ITKJ_BRIDGE_FLUTTER_ROOT`. Added to the machine
`PATH`: Git, Python, `C:\tools\bin` (`python3.cmd` and `pip3.cmd` shims), `C:\tools\cargo\bin`, LLVM, Flutter.
Keeping the Rust, pub, and vcpkg caches under `C:\tools` makes the build independent of which account runs it.

## What the build does

`build.ps1` runs these stages in order. The right column is the step in upstream's workflow it mirrors.

| Stage | What | Upstream step |
|---|---|---|
| `source` | Clone, check out the commit, update submodules, reset, apply patches | "Checkout source code" |
| `flutterpatch` | Apply the dropdown-menu patch to the Flutter SDK if it is not applied yet | "Patch flutter" |
| `vcpkg` | `vcpkg install --triplet x64-windows-static --x-install-root=%VCPKG_ROOT%\installed` in the source tree, with `VCPKG_DEFAULT_HOST_TRIPLET=x64-windows-static` | "Install vcpkg dependencies" |
| `bridge` | With Flutter 3.22.3 and `extended_text` pinned to 13.0.0: `flutter pub get`, then `flutter_rust_bridge_codegen --rust-input ./src/flutter_ffi.rs --dart-output ./flutter/lib/generated_bridge.dart --c-output ./flutter/macos/Runner/bridge_generated.h`. `pubspec.yaml` and `pubspec.lock` are put back afterwards | job `generate_bridge` in `bridge.yml` ("Restore bridge files" in the Windows job) |
| `build` | `python build.py --portable --flutter --skip-portable-pack --hwcodec --vram`, which runs `cargo build --locked --release` for the virtual display library, `cargo build --locked --features hwcodec,vram,flutter --lib --release`, and `flutter build windows --release` | "Build rustdesk" |
| `package` | Copy `flutter\build\windows\x64\runner\Release` to the output folder. For `upstream` and `host`, add the `usbmmidd_v2` virtual display driver and the printer driver (both checked against pinned SHA-256 values). For the patched flavors, write `LICENSE.txt` (the source tree's license, AGPL-3.0) and `NOTICE.txt` (product and release label, the upstream commit, each patch file with its date and subject, the build date, and `-SourceUrl`); the installer carries both and installs them next to the program. Fail if `WindowInjection.dll` or `RuntimeBroker_rustdesk.exe` is in a patched build | rest of "Build rustdesk" |
| `installer` | Remove the `dpiAware` line from `res/manifest.xml` (put back afterwards), then in `libs/portable`: `pip install -r requirements.txt` and `python generate.py -f <output folder> -o . -e <output folder>\<program>.exe`. For the patched flavors with `--appended <output root>\<program name>.payload.bin` (client patch 0024): the packer is built with an empty payload, and `<program name>-<version>-install.exe` (`<program name>-<version>.exe` for `support`) is the packer followed by that file. For `upstream`, `target\release\rustdesk-portable-packer.exe` is copied to that name as it is | "Build self-extracted executable" |

The installer is upstream's portable packer: one executable that carries the program folder compressed with brotli
(for `host` and `viewer`, after the packer rather than compiled into it, so the server can sign what is inside).
When started it unpacks into `%LOCALAPPDATA%\<program name in lower case>` of the account running it and starts
the program from there with the arguments it was given, so `--silent-install` on the installer installs the
program. The file name must keep ending in `install.exe`: that ending is what makes a double-click open the install
page. The build signs nothing. When the installer is published, the IT-Kajigger server signs every program in its
payload (the `.exe` and `.dll` files that will be installed; files that arrive signed, such as the drivers, keep
their own signature), packs the payload again, and then signs the installer itself.

Output of a `host` build: `ITKJ-Remote.exe`, `itkj_remote_core.dll`, `flutter_windows.dll`, the plugin DLLs,
`dylib_virtual_display.dll`, `printer_driver_adapter.dll`, `data\`, `drivers\RustDeskPrinterDriver\`, and
`usbmmidd_v2\` (79.5 MB). A `viewer` build has `ITKJ-Remote-Viewer.exe` and no drivers (78.0 MB). An `upstream`
build has `rustdesk.exe` and `librustdesk.dll` (79.6 MB).

### Upstream steps left out

These only matter to upstream's release process, or are not wanted in ITKJ Remote:

- Code signing through upstream's signing service (`res/job.py sign_files`) and the signature checks after it.
  The IT-Kajigger server signs the installers when they are published (`docs/remote-access.md`, "Code signing").
- `WindowInjection.dll` from `rustdesk-org/RustDeskTempTopMostWindow` (job `build-RustDeskTempTopMostWindow`), the
  helper for upstream's main privacy mode. It must never be added to an ITKJ Remote build; the `package` stage
  checks for it.
- The packer template and the MSI (`res/msi`, WiX 4, `nuget restore`, `msbuild msi.sln`) with its template.
- SBOM generation (Syft), update metadata, artifact upload, and the GitHub release.
- `cargo test` ("Run the Rust tests").
- The GitHub Actions vcpkg binary cache and the Rust cache. A local vcpkg binary cache in `C:\tools\vcpkg-cache`
  takes their place.

## On GitHub Actions

`.github/workflows/remote.yml` runs these scripts on a GitHub-hosted Windows runner: `setup-toolchain.ps1 -LlvmRoot
C:\tools\llvm` (the runner has an LLVM of its own in the default folder, so the pinned one goes beside it and first on
PATH), then `build.ps1` for each flavor (host, viewer, support) with `-Version` from `remote/VERSION` and `-SourceUrl` set to the repository.
The release workflow calls it and puts all three setup files in the server image. A build of the same sources (patches,
assets, scripts, `remote/VERSION`) comes from the Actions cache, and a push to `main` that changes them builds ahead
of the next release. Bump `remote/VERSION` with every patch change, so a new build never shares a version with an
old one.

## Release 1.5.3-itkj.10

Built on 2026-12-07 from the pinned commit plus the 104 patches at IT-Kajigger `main` `4fb4d02`, `-Version
1.5.3-itkj.10`, `-SourceUrl https://github.com/Slopapalooza/it-kajigger`, no `-PinRendezvous`, incrementally (21
minutes for both flavors). It carries the fixes for the lab run of review pass 3: client patches 0101-0104 (the Mark
of the Web on files pasted from a device, the names of files a download leaves out, and file transfer opened from
IT-Kajigger for a connected session). Releases itkj.7 to itkj.9 are described with their lab runs in
`docs/remote-access.md`.

| File | Bytes | SHA-256 (as built, before the server signs it) |
|---|---|---|
| `ITKJ-Remote-1.5.3-itkj.10-install.exe` (host) | 26,030,414 | `2b46fc39041cbbe6f23ac7414154da7067bb51e8a629e24cb38e9f171101e289` |
| `ITKJ-Remote-Viewer-1.5.3-itkj.10-install.exe` (viewer) | 25,511,725 | `920935acb2abb6e5e79a4be020260eb01ad9467206977364b9dbdfc260670bfb` |

## Release 1.5.3-itkj.6

Built on 2026-12-01 from the pinned commit plus the 27 patches at this branch's commit `bccc813`,
`-Version 1.5.3-itkj.6`, `-SourceUrl` set to this repository's address, no `-PinRendezvous`, incrementally (about 22
minutes for both flavors). It is the refreshed UI:
- client patch 0025: a simpler connection window on the device, with the chat in it;
- 0026: a labeled, grouped viewer toolbar and a chat that docks to the side;
- 0027: the device reports each chat message to the IT-Kajigger server.

itkj.6 does not contain client patch 0028 (permission defaults: terminal, tunnels, and five others off unless a session
allows them). That patch was written on another branch at the same time and numbered 0025 there; it became 0028 when
the branches were merged. Agents from 0.1.16 write the same seven options as `N` on the device, so devices are covered
until the next module release, which should be built from all 28 patches.

The server keeps the chat only if it has the session chat log (migration `0071_remote_chat.sql`). As with itkj.5,
the server signs the programs inside when it publishes the installers: 16 in the host build, 15 in the viewer.

| File | Bytes | SHA-256 (as built, before the server signs it) |
|---|---|---|
| `ITKJ-Remote-1.5.3-itkj.6-install.exe` (host) | 26,000,165 | `5606542b946420b046be2f8ff59197c870958011d3aaa92fff787e860f655916` |
| `ITKJ-Remote-Viewer-1.5.3-itkj.6-install.exe` (viewer) | 25,486,227 | `283c93f6be147791c35126c395c643efa280bc398902540f6803ba0a78f05448` |

Publishing a new server image doesn't change what devices run. Devices get the newest published module release,
and the viewer download serves the newest viewer release, so a client change reaches them only when its installers
are uploaded as a release.

## Release 1.5.3-itkj.5

Built on 2026-11-28 from the pinned commit plus the 24 patches, `-Version 1.5.3-itkj.5`, `-SourceUrl` set to this
repository's address, no `-PinRendezvous`, incrementally (about 21 minutes for both flavors). It adds client patch
0024: the payload follows the packer, so the server signs the programs inside when it publishes the installer (16
in the host build, 15 in the viewer). Signing and packing again take about 12 seconds per installer on the
development server and make it about 10% larger (28.6 MB for the host).

| File | Bytes | SHA-256 (as built, before the server signs it) |
|---|---|---|
| `ITKJ-Remote-1.5.3-itkj.5-install.exe` (host) | 25,984,440 | `a26efc618d1d2bf9ee00f96dbb00e27e32bb57561f0f4b8a3f36c6a4d54095f8` |
| `ITKJ-Remote-Viewer-1.5.3-itkj.5-install.exe` (viewer) | 25,470,676 | `135dab7dfd4aac2c1a50c8b229e55ee6190310e3c1a70378524425816712d60e` |

## Release 1.5.3-itkj.4

Built on 2026-11-28 from the pinned commit plus the 23 patches, `-Version 1.5.3-itkj.4`, `-SourceUrl` set to this
repository's address, no `-PinRendezvous` (the viewer is held to the server of its first session), again
incrementally. It adds client patches 0022 (viewer links) and 0023 (password before the Accept prompt), and the build
now writes `LICENSE.txt` and `NOTICE.txt` into the program folder. See `docs/remote-access.md`, "Open findings from
the review of 2026-11-28".

| File | Bytes | SHA-256 (as built, before the server signs it) |
|---|---|---|
| `ITKJ-Remote-1.5.3-itkj.4-install.exe` (host) | 25,981,440 | `5cc9e52943696056a6461c2ae5274a2678b8892390295f1666cac55d0b151678` |
| `ITKJ-Remote-Viewer-1.5.3-itkj.4-install.exe` (viewer) | 25,468,928 | `f8a8f16d9f924d2a8876f8d45410aaf81ab13d8cabd7856f30a0530c798ec1fc` |

## Release 1.5.3-itkj.3

Built on 2026-11-28 from the pinned commit plus the 21 patches, `-Version 1.5.3-itkj.3`, `ITKJ_SOURCE_URL` empty,
again incrementally (about 25 minutes for both flavors). It adds client patch 0021; see `docs/remote-access.md`,
"Release 1.5.3-itkj.3".

| File | Bytes | SHA-256 (as built, before the server signs it) |
|---|---|---|
| `ITKJ-Remote-1.5.3-itkj.3-install.exe` (host) | 25,973,760 | `81452a8fae0edc5b1596e1d0d0234ef6e81a16e1ac67a313094e4f645ed80d45` |
| `ITKJ-Remote-Viewer-1.5.3-itkj.3-install.exe` (viewer) | 25,462,272 | `a88ed0e896a020e405492a6e02ee21a91d83bf1117ed900df75815f39be12b1d` |

Tests on the build machine must cover the installer's own window, not only `--silent-install`: the window is what
starts the viewer afterwards, and that start was the fault in itkj.2. Start the installer without arguments, choose
"Accept and install", and check that the viewer it starts is not elevated and opens a link. Since client patch 0077
the viewer's setup has no window: start it without arguments as a normal user, approve the administrator prompt, and
check the same two things.

## Release 1.5.3-itkj.2

Built on 2026-11-28 from the pinned commit plus the 20 patches, `-Version 1.5.3-itkj.2`, `ITKJ_SOURCE_URL` empty.
An incremental build in the tree of itkj.1 (host about 15 minutes, viewer about 10), so the build date shown on the
About page is still that of the first build; use `-Clean` for a release that goes to customers.

| File | Bytes | SHA-256 (as built, before the server signs it) |
|---|---|---|
| `ITKJ-Remote-1.5.3-itkj.2-install.exe` (host) | 25,975,808 | `9bf850f4037bbb0c356b74fd9407cc0d1e7591e897b1ef5a1323c4e244a8cd7d` |
| `ITKJ-Remote-Viewer-1.5.3-itkj.2-install.exe` (viewer) | 25,459,712 | `2abf234907d10fcc4ed6a736d8bb6a2da4d189095ec5e93aaf10e3ca012f5d7c` |

What changed and how it was checked is in `docs/remote-access.md`, "Release 1.5.3-itkj.2". The viewer installed over
itkj.1 on the build machine: the two `ITKJ-Remote-Viewer Service` firewall rules and the `.itkj-remote-viewer` open
command were removed, the link scheme stayed, and the uninstall entry reads `1.5.3-itkj.2`. The
`SoftwareSASGeneration` policy value that itkj.1 set on that machine is not reset by the upgrade.

## Release 1.5.3-itkj.1

Built on 2026-11-27 from the pinned commit plus the 15 patches, `ITKJ_SOURCE_URL` empty.

| File | Bytes | SHA-256 |
|---|---|---|
| `ITKJ-Remote-1.5.3-itkj.1-install.exe` (host) | 25,977,344 | `c7262cf7088e50d661cd2f4a72f3b9a539a3b323576e709c75626d28f8db8966` |
| `ITKJ-Remote-Viewer-1.5.3-itkj.1-install.exe` (viewer) | 25,461,760 | `3261af440b3a9a4d7191675c455bd24bbc7fa28b63ce90bae5ba5d60900ffba2` |

Version resources: the programs say CompanyName `ITKJ`, ProductName `ITKJ Remote` or `ITKJ Remote Viewer`, file
version `1.5.3+71`; the installers say `ITKJ Remote Setup`, product `ITKJ Remote`, version `1.5.3`.

### Version number

Since release itkj.2 the programs show the release label given with `-Version` (compiled in as `ITKJ_VERSION`,
client patch 0020): `--version`, the About page, and `DisplayVersion` in the uninstall entry. Release itkj.1 showed
upstream's `1.5.3` in all three. Everything else still carries upstream's number, which comes from three files:

| File | Feeds |
|---|---|
| `Cargo.toml` (`version = "1.5.3"`), and the matching entry in `Cargo.lock` because the build uses `--locked` | The version sent to the other side of a session, the numeric `Version*` values of the uninstall entry, the installer name `build.py` would choose, and what `--version` and the About page show when no label is given |
| `flutter/pubspec.yaml` (`version: 1.5.3+71`) | File version of the program (`1.5.3+71`); must stay numeric |
| `libs/portable/Cargo.toml` (and its `Cargo.lock`) | File version of the installer |

The label is kept apart from `Cargo.toml` on purpose. The two sides of a session compare the crate version to decide
which protocol features the other side has, and the installer builds the numeric values of the uninstall entry by
splitting it at the dots; a suffix there would have to be checked against both.

The build date shown on the About page and in the uninstall entry is written by a cargo build script, which runs
again only when cargo has a reason to (a clean build, or a change to the files it watches). After incremental builds
the date is that of an earlier build; use `-Clean` for a release.

### What the smoke test on the build machine showed

Viewer (`ITKJ-Remote-Viewer-1.5.3-itkj.1-install.exe --silent-install`, elevated): exit code 0 after 6 seconds;
installs to `C:\Program Files\ITKJ-Remote-Viewer`; Start menu folder with a program and an uninstall shortcut, no
desktop shortcut; `HKLM\Software\Classes\itkj-remote-viewer` with `URL Protocol` and the command
`"...\ITKJ-Remote-Viewer.exe" "%1"`; no service. The window shows the new icon, no ID or password pane, no address
book or group tabs, and no account page in the settings. A link without `key` is refused with "This link is missing
the server key. Start the session again from IT-Kajigger."; a link with a wrong key ends in "Key mismatch". Things
it also does that the viewer does not need: firewall rules named `ITKJ-Remote-Viewer Service` (inbound and
outbound), the `SoftwareSASGeneration` policy set to 1, and a file type `.itkj-remote-viewer` (`--play "%1"`).

Host (`<installer> --silent-install printer=0`), from an elevated SSH session and from a scheduled task running as
SYSTEM in session 0: both work, exit code 0 after 4 to 15 seconds, service running within that time. Result:
service `ITKJ-Remote` (display name `ITKJ-Remote Service`, automatic, LocalSystem, `"C:\Program
Files\ITKJ-Remote\ITKJ-Remote.exe" --service`) and a `--server` process in the console session; no shortcut in any
Start menu, desktop, or Startup folder; no link scheme (`HKLM\Software\Classes\.itkj-remote` exists but only stores
the install options); no window, toast, or tray icon; firewall rules `ITKJ-Remote Service`; no printer.

For the code that drives the host:

- The only output of a successful install is three lines from the packer (`executing ...`, `Windows version: 10.0`,
  `is windows7: false`). Check for the service instead of parsing it.
- The installer leaves its unpacked copy behind: 79.5 MB in `%LOCALAPPDATA%\itkj-remote` of the installing account
  (`C:\Windows\System32\config\systemprofile\AppData\Local\itkj-remote` for SYSTEM). Delete it after the install.
- Commands print to a pipe and exit with code 0 in about 0.1 to 0.2 seconds: `--get-id` prints the ID and a line
  feed; `--config "host=...,key=...,api=...,relay=..."` prints nothing and `--option custom-rendezvous-server`,
  `--option key`, `--option api-server`, `--option relay-server` read the values back; `--option approve-mode click`
  prints nothing and `--option approve-mode` then prints `click`; `--password <text>` prints `Done!`;
  `--password ""` also prints `Done!` and stores an empty password; `--password` without a value prints nothing.
  An override cannot be changed: `--option direct-server Y` prints nothing and the option still reads `N`.
- An argument list the program does not recognize starts the full user interface, invisibly when the caller is in
  session 0, and it does not exit. Always run these commands with a timeout and kill on expiry.
- `--uninstall` exits with code 1 and prints nothing even though it works (the uninstall script stops the process
  that started it). About 20 seconds later the service, the program folder, the firewall rules, the uninstall entry,
  and the install-options key are gone.
- Left behind by `--uninstall`: the configuration folder
  `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\ITKJ-Remote` (ID, key pair, server settings, logs; a
  reinstall picks it up), the unpacked installer copy mentioned above, log folders under `%APPDATA%\ITKJ-Remote` of
  every account that ran a command, and the `SoftwareSASGeneration` policy value.
- The ID comes from the machine and stays the same across an uninstall, a deleted configuration folder, and a
  reinstall. Unpatched RustDesk computes the same ID on the same machine.

Not tested: a real session (no rendezvous server with a known key was available), so the session toolbar was not
seen. From the code, the host reports privacy mode as unsupported and sends an empty list of implementations, and
the viewer's toolbar adds the entry only when the host reports support.

## Timings and disk use

Measured on the build machine below (6 cores, 12 GB RAM, thin-provisioned SSD storage).

Toolchain setup, 19 min 49 s in total:

| Step | Time |
|---|---|
| Git | 1 min 9 s |
| Python | 52 s |
| Visual Studio Build Tools | 6 min 52 s |
| Rust | 24 s |
| LLVM | 1 min 30 s |
| vcpkg clone and bootstrap | 35 s |
| Flutter 3.24.5, precache, engine | 2 min 20 s |
| Bridge tools (Flutter 3.22.3 and two `cargo install` builds) | 6 min 5 s |

Clean build of unmodified upstream, without the installer, 50 min 33 s in total:

| Stage | Time | Notes |
|---|---|---|
| `source` | 11 s | Clone with submodules |
| `flutterpatch` | under 1 s | |
| `vcpkg` | 21 min 45 s | ffmpeg 8.9 min, aom 4.2 min, libvpx 4.1 min, libyuv 1.4 min, the rest under a minute each |
| `bridge` | 9 min 18 s | About 7 minutes of it is the first `cargo metadata`, which downloads every crate and git dependency without printing anything |
| `build` | 19 min 15 s | cargo 3 min 59 s for the virtual display library and 12 min 47 s for the main library, `flutter build windows` 2 min 11 s |
| `package` | 2 s | |

Patched builds, in a tree that already holds an upstream build:

| Build | Total | `source` and `bridge` | `build` | `installer` |
|---|---|---|---|---|
| `host`, first build with the patches | 13 min 13 s | 1 min 42 s (apply 15 patches, regenerate the bridge in 91 s) | 7 min 39 s (cargo 5 min 24 s, Flutter 2 min 7 s) | 3 min 45 s |
| `viewer`, right after `host` | 9 min 6 s | skipped | 5 min 38 s (cargo 4 min 26 s, Flutter 1 min 8 s) | 3 min 23 s |

The `installer` stage is almost all brotli compression at the highest level, on one core.

Incremental rebuilds (upstream flavor, without the installer):

| Case | Time |
|---|---|
| Nothing changed | 29 s |
| One Rust file and one Dart file touched | 5 min 39 s (the `rustdesk` crate recompiles as a whole, 5 min 7 s; Flutter 21 s) |
| vcpkg dependencies unchanged | 3 to 6 s for the `vcpkg` stage |

Disk, after one clean build (about 35 GB on top of a fresh Windows install; give the machine 100 GB or more):

| Folder | Size |
|---|---|
| `C:\tools` (Rust, cargo registry, two Flutter SDKs, pub cache, vcpkg cache) | 10.2 GB |
| `C:\vcpkg` (of which `buildtrees` 1.4 GB, `installed` 0.3 GB) | 7.1 GB |
| `C:\src\rustdesk` (of which `target` 4.7 GB) | 5.3 GB |
| Visual Studio Build Tools and Windows SDK | 5.2 GB |
| LLVM | 2.3 GB |
| Each output folder | 0.1 GB |

## Problems and fixes

- **The Windows job has no bridge codegen step.** It downloads the generated files from a Linux job. `build.ps1`
  generates them locally the way `bridge.yml` does, with a second, older Flutter SDK. The generated files are
  ignored by git, and the stage is skipped while the commit and patch set stay the same.
- **`python3` does not exist with the python.org installer**, and upstream's scripts call it. The setup script adds
  `python3.cmd` and `pip3.cmd` shims in `C:\tools\bin`. The `python.exe` in `WindowsApps` is only a Store stub.
- **PowerShell scripts are disabled by default** on a fresh machine. Run the scripts with `powershell
  -ExecutionPolicy Bypass -File ...` instead of changing the policy.
- **`powershell -File` cannot pass an array.** `-Stages source,vcpkg` arrives as one string, so `build.ps1` splits
  stage names at commas itself.
- **Native tools writing to stderr stop a script in Windows PowerShell 5.1** when `$ErrorActionPreference` is
  `Stop` (git, cargo, and flutter all write progress there). Both scripts run native commands through an
  `Invoke-Native` wrapper that relaxes the preference and checks the exit code instead.
- **Builds started from SSH die with the session**, and scheduled tasks run at low priority by default. See
  "Running a long build over SSH".
- **`Expand-Archive` is very slow on the 1 GB Flutter archive.** The setup script uses the `tar.exe` that ships
  with Windows.
- **The custom engine URL is a moving target.** `rustdesk/engine` publishes `windows-x64-release.zip` under a
  release named `main` and replaces it in place. The setup script now refuses an archive that does not match the
  pinned SHA-256 (`-EngineSha256` takes a new one after it has been checked) and records what it installed in
  `C:\tools\flutter\itkj-engine.sha256`. The drivers are pinned the same way in `build.ps1`.
- **Applying patches on every run would defeat incremental builds**, because patched files get new timestamps.
  `build.ps1` stores a hash of the commit and the patch set and leaves the tree alone while it is unchanged.
- **Upstream moves the Release folder; `build.ps1` copies it**, so the next incremental Flutter build still finds
  its previous output.
- **The packer step prints nothing for minutes** when Python's output is redirected to a log. `build.ps1` sets
  `PYTHONUNBUFFERED=1`.
- **Upstream removes `dpiAware` from `res/manifest.xml` for the packer in place.** `build.ps1` restores the file
  and its timestamp afterwards so the tree stays clean and cargo sees no change.
- Warnings that are expected: vcpkg reports CRT-linkage post-build warnings for the overlay `opus` port, cargo
  prints 17 warnings for the `rustdesk` crate (the same number with and without the patches), `flutter doctor`
  reports no Android toolchain or Chrome, and `flutter pub get` lists many newer package versions.

## Build machine

The builds described here were made on a virtual machine with Windows 11 Pro, 6 cores, 12 GB RAM, and a 160 GB
disk, cloned from a clean Windows installation and reached over OpenSSH with PowerShell as the shell. Take a
snapshot before any tool is installed, one after the unmodified upstream build, and one after the patched builds.

What had to be done to the clone before it was usable as a build machine:

- Renamed and given new SSH host keys (deleted `C:\ProgramData\ssh\ssh_host_*`; the service creates new ones at
  the next start), so it does not share an identity with the machine it was cloned from.
- `C:` could not be extended into the larger disk because the recovery partition sits behind it. `reagentc
  /disable`, remove the recovery partition, `Resize-Partition` to the maximum, `reagentc /enable` (the recovery
  image then lives on `C:`).
- Windows had started device encryption on `C:` by itself (BitLocker "used space only", protection off, no key
  protectors). Turned off with `manage-bde -off C:` and `PreventDeviceEncryption=1`, which also was required
  before `reagentc /enable` would work.
- Sleep, hibernate, and disk and monitor timeouts turned off with `powercfg`.

Layout on the machine:

| Path | Content |
|---|---|
| `C:\itkj\scripts` | Copies of `setup-toolchain.ps1` and `build.ps1`, and small test helpers |
| `C:\itkj\patches` | The patch series used for the last patched build |
| `C:\itkj\logs` | Job logs (`setup.log`, `build-clean-upstream.log`, `build-host.log`, `build-viewer.log`) |
| `C:\itkj\out` | One folder, one `build-info.json`, and one installer per flavor |
| `C:\itkj\cache` | Stamps and downloaded driver archives |
| `C:\src\rustdesk` | Source tree at the pinned commit (currently with the patches applied) |
| `C:\tools`, `C:\vcpkg` | Toolchain |

After install tests on the build machine: `"C:\Program Files\ITKJ-Remote-Viewer\ITKJ-Remote-Viewer.exe"
--uninstall` removes the viewer, and the host installer sets the `SoftwareSASGeneration` policy value to 1.

Not done: Microsoft Defender real-time scanning is still on for the build folders. Excluding `C:\src`, `C:\tools`,
and `C:\vcpkg` would shorten builds, at the cost of a weaker security setting on that machine.
