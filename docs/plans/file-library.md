# File library and IT folder: design

Date: 2026-12-16. Status: **approved by the maintainer on 2026-12-16** with the recommended answers, except Q1 (the
default IT folder is `%ProgramData%\ITKJ`) and Q5 (zip archives are allowed, with the choice to unpack them and
where). Section 12 records the answers; section 12.1 is the zip design. Reviewed against `main` at ee84148 (server
0.1.17, agent 0.1.37); built on branch `claude/file-library` from 4fd58f8.

## 1. What it is

Technicians upload files once (installers, tools, configuration files) and IT-Kajigger delivers them to the devices
of the clients that should have them. On each device the files land in one folder that only SYSTEM and Administrators
can change, so a standard user cannot replace a file that a script later runs as SYSTEM. Before a script uses a file,
the agent checks it against the SHA-256 the server recorded at upload and holds it so nothing can change it while the
script runs.

The same change adds the **IT folder**: a setting for the folder the agent creates and locks on every device, at
install and on devices that are already installed. Library files go in its `Library` subfolder; the rest of the
folder is the MSP's own (logs, tools), protected by the same rules.

The threat this is built against: a standard user (or malware running as one) who plants or replaces a file that a
SYSTEM script will run, or a DLL beside it. Administrators of the device can change anything on it and are out of
scope; the agent still notices and reports when one of them changes a library file.

## 2. Storage on the server

- **Where.** Content-addressed under `DATA_DIR/library/<first 2 hex>/<sha256>`, apart from documentation files
  (`DATA_DIR/files`), so neither feature's cleanup can remove the other's content. Versions with equal content share
  one blob.
- **Uploads.** In 8 MiB chunks (`POST` to start, `PUT` each chunk, then create the file or version). A reverse proxy
  with a small request body limit does not get in the way, a dropped connection resumes, and a multi-gigabyte upload
  never sits in memory. The server hashes the assembled file itself; it never takes the browser's word for the hash.
  It refuses an upload when the disk would keep less than 2 GiB free.
- **Size limit.** Open question Q4.
- **Expected hash (optional).** The upload form takes the SHA-256 a vendor publishes. When the server's hash differs,
  the upload is refused and nothing is stored.
- **Versions.** A library file has numbered versions (1, 2, 3). Uploading a version makes it current unless the
  technician unticks "Make it current". "Make current" on an older version is the rollback; devices follow within
  minutes. The newest five versions are kept, the current one always; older ones are deleted when a new one arrives.
  A version a queued job still names is kept until that job finishes.
- **Per version** the server keeps: SHA-256, size, the original file name, who uploaded it and when, a note, the
  signature the first device found (section 5.6), and the VirusTotal answer if Q6 is yes.
- **Tampering on the server disk.** The SHA-256 lives in the database and reaches the agent over its own connection.
  A blob changed on disk fails the agent's check and is reported; it is never placed.

## 3. Scope: which clients get a file

- Each library file is available to **all clients** or to **chosen clients** (one or more).
- Devices of other clients never get it. The server leaves it out of their policy, refuses a script run that names
  it, and the agent download endpoint answers 403 for their device keys.
- When a client is taken out of a file's scope, its devices delete the file at their next sync.
- Technicians limited to selected clients see files available to all clients or to one of their clients, and can use
  them only on those clients' devices.

## 4. Delivery and where files land

Every device keeps library files in `<IT folder>\Library\<file name>`. The file name on the device is set per library
file (default: the uploaded name) and is unique across the library, so the path is stable: a scheduled task or a
shortcut can point at it, and a technician on the device knows where to look. Per-client variants get their own names
(`office-config-acme.xml`).

Three ways a file reaches a device:

1. **Policy (keeps it there).** A new **Files** section in the policy editor lists library files. Devices under the
   policy keep the current version, replace it when a new version becomes current (each device waits a random 0 to 10
   minutes, so a new 3 GiB version does not reach 500 devices in the same second), and delete it when the entry is
   removed or turned off. Entries merge across folder levels like the other policy lists.
2. **Script (fetched for the run).** A script variable of the new type **Library file** names a file (section 7).
   The job carries the file's current version; the agent fetches it if it does not have it, checks it, and runs the
   script. A file fetched this way stays 30 days after its last use, so the next run does not download it again.
3. **Send now (staging ahead).** "Send to devices" on a file's page queues a fetch for chosen devices, for example to
   put a large installer in place before a maintenance window. Kept like script fetches. To keep a file on devices
   for good, use a policy.

Devices whose agent is older than the release that adds this (agent 0.1.38) get nothing: the file's device list shows
"agent too old", and a script run that names a library file is refused for them with that reason.

Downloads use `GET /agent/v1/library/{version_id}` with the device key, resume after a dropped connection (HTTP
range requests), and run at most two at a time per device. The agent keeps at least 2 GiB free after a download, or
fails with that reason.

## 5. Write protection on the device

### 5.1 Folder rules

`<IT folder>` and `<IT folder>\Library` get the rules the agent's `public` folder already has: inheritance broken,
SYSTEM and Administrators full control, Users read and run, nobody else. Owner: Administrators. This also blocks DLL
planting: a program run from `Library` cannot be made to load a DLL a user put beside it.

A library file can be marked **Hidden from users**: SYSTEM and Administrators only, for a configuration file that
carries a license key. A script that runs as the signed-in user cannot read such a file, and the run is refused with
that reason before it starts.

### 5.2 Creating the folder, and a folder that is already there

- **Not there:** created with its rules in place from the first moment.
- **A link or junction:** never used. The agent reports it; no library file is delivered until it is fixed.
- **Owned by anyone but SYSTEM, Administrators, TrustedInstaller, or a member of Administrators:** a standard user
  may have made it in advance (any user can create folders at the root of `C:`). It is renamed to
  `<name>.untrusted-<random>` with a warning, as `install` already does for the agent's data folders, and a fresh one
  is made.
- **Owned by an administrator** (an MSP that already uses that folder): adopted. The agent sets its rules and resets
  inherited permissions below it, so folders an administrator made inside it inherit the locked rules. Items with
  explicit permissions of their own keep them, and the agent reports any that still let other accounts write.
- The whole path above the folder must pass the agent's existing trust check: no link or junction on the way, and no
  folder above it that a standard user could rename or change.

### 5.3 Placing a file

The agent downloads into `Library\.staging` (same folder rules, same drive), checks size and SHA-256 while it
downloads and again once the file is complete, and renames it into place. A new version replaces the old one by
rename; when the old one is held open (a program from it is running), it is renamed aside and deleted later, as Ghost
Shell's Files panel does. A file one of the agent's own jobs is using is replaced only after that job ends.

### 5.4 Check before a script uses a file

At the start of every job that names a library file, for each file:

1. The IT folder path passes the trust check (5.2).
2. The file is opened without following links; it must be a regular file owned by SYSTEM or Administrators whose
   permissions let nobody else write to it.
3. The agent keeps that handle open, allowing others to read and run the file but not to write, delete, or rename
   it, and computes the SHA-256 through the same handle.
4. Size and SHA-256 must match the version the job names.
5. The handle stays open until the job ends, so nothing can change the file between the check and the run (an
   administrator included).

If a check fails, the agent sets the file aside, downloads the version again, and checks again. If it still fails, the
job fails before the script starts and says why. The job's output starts with a line per file:
`Installer: C:\ProgramData\ITKJ\Library\setup.exe (version 3, SHA-256 1a2b3c...) checked`.

### 5.5 Drift and tampering

- At every policy change and once an hour, the agent checks the rules of the IT folder and `Library` and sets them
  back when someone changed them (event, severity warning).
- It checks each library file's size, time, and file ID hourly and its SHA-256 once a day. A changed file is replaced
  from the server and reported: "setup.exe was changed on the device; the agent replaced it" (severity warning, in the
  device's activity and the file's device list).
- Items in `Library` that the agent did not put there are listed as "not from the library" and left alone.

### 5.6 What the device reports

A new `library` inventory section: the IT folder's path and state, and each library file with its version, state
(present, downloading, failed, replaced), error, and when it was last checked. For a version it has not reported
before, the agent includes the file's Authenticode signature (signer and whether it is valid), checked with the code
Ghost Shell's Files panel already has. The server shows it on the version: "Signed by Example Corp (valid)".

## 6. Rights in the app and audit

- New permission **Manage the file library** (`library.edit`, Devices group): upload files and versions, make a
  version current, choose clients, rename, delete. Like **Edit automation** it acts across clients, so technicians
  limited to selected clients never get it. Which built-in roles get it: Q3.
- Seeing the library and each file's device status: **View devices**.
- Downloading a file's content in the browser: **Run on devices** or **Manage the file library**. Anyone who can run
  scripts could already copy the file off a device.
- Putting a file in a policy or a script's variable: **Edit automation** (unchanged). Running a script that uses one:
  **Run on devices**, on a device whose client is in the file's scope.
- Deleting a file is refused while a policy, script, or scheduled task names it; the answer lists them. Devices
  delete it at their next sync.
- **Audit:** every create, version upload (with its SHA-256), make current, scope change (old and new client list),
  rename, delete, download, and Send now. Device-side events (delivered, check failed, replaced after a change, folder
  rules set back) go to the device's activity.

## 7. Script references

- New script variable type **Library file**. Its default and its value (a manual run, a policy's scheduled script, a
  scheduled task) is a library file chosen from a picker. One script can serve every client: each client's policy
  picks its own configuration file for the same variable.
- On the device the variable holds the file's full path, for example `$env:Installer` =
  `C:\ProgramData\ITKJ\Library\setup.exe`. The script never types a path and never sees a file that failed its check.
- The agent also sets `ITKJ_IT_FOLDER` and `ITKJ_LIBRARY` in every script job. Technicians cannot define names that
  start with `ITKJ_` (already reserved), so a script can trust them.
- A manual run, scheduled run, or condition run checks scope when the job is created; a file outside the device's
  client's scope fails the run with that reason.

## 8. IT folder setting

- **Where:** Administration › Settings, new **IT folder** tab. Per-client override: Q2.
- **Default:** `%ProgramData%\ITKJ` (Q1).
- **Allowed values:** a path on a local drive, which may start with `%SystemDrive%`, `%ProgramData%`, or
  `%ProgramFiles%` (expanded on the device). Refused: network paths, a drive root, anything under `%SystemRoot%`,
  `C:\Users`, the agent's own program and data folders, relative paths, `..`, names ending in a dot or space, device
  names, and paths over 200 characters. A drive that does not exist on a device is reported there and nothing is
  delivered.
- **At install:** the enrollment answer carries the folder, and `itkj-agent install` creates and locks it before the
  service starts.
- **Existing installs:** every policy the server sends carries the folder, so devices create it within a minute of
  updating to agent 0.1.38. No reinstall.
- **Changing it:** devices create the new folder, move their library files there (checked again on arrival), and
  delete the old `Library`. The rest of the old folder is the MSP's and stays as it is; the device's activity says so.
- **Uninstall:** removes `Library`, and the IT folder only when it is then empty.
- **Safe mode** (development): the agent creates no IT folder and delivers no library files; a script that names one
  is refused as other system changes are.

## 9. Protocol changes (docs/agent-protocol.md)

- Capability `file_library` (agent 0.1.38).
- Enrollment answer: `it_folder`.
- Policy: `library: { folder, files: [{ id, version_id, name, sha256, size, hidden }] }`, always present for agents
  that announced the capability (the folder at least).
- `script` job payload: `files: [{ variable, file_id, version_id, name, sha256, size, hidden }]`.
- New job kind `library_fetch` (Send now): `{ files: [...] }`.
- `GET /agent/v1/library/{version_id}`: device key, scope checked, range requests, `X-Kajigger-SHA256`.
- Inventory section `library`; events for replaced files and reset folder rules.
- New section 15, "File library and IT folder", with the rules of section 5.

## 10. API (docs/api/rmm.md, new section "File library")

`/api/v1/rmm/library`: list and get (with versions, scope, where it is used, device counts), create, patch (name,
file name, description, scope, hidden), delete; `/uploads` (start, chunk, cancel); `/{id}/versions` (add, make current,
delete an old one, download); `/{id}/devices` (status per device); `/{id}/send` (Send now). Settings: `it_folder`
(admin), and the client override if Q2 is yes. Migration `0190_file_library.sql` (0181 to 0189 are reserved for the UI
review).

## 11. UI

- **Automation › File library** (`/file-library`, and `/c/:clientId/file-library` for one client): name, file name
  on the device, size, current version, SHA-256 (copy), available to, used by, devices (present, failed).
- **File page:** versions (upload, make current, download, signature, VirusTotal), scope, Hidden from users, where it
  is used, devices with their state, Send to devices.
- **Policy editor:** Files section. **Script editor:** Library file variable type, picker in every place variables
  are entered.
- **Device page:** library files on the device and the IT folder's state.
- **Settings:** IT folder tab; the client override on the client's settings page if Q2 is yes.
- `whatsNew.ts` entry; the demo gets sample files.

## 12. Decisions (2026-12-16)

- **Q1. Default IT folder: `%ProgramData%\ITKJ`** (the maintainer's choice). That is the agent's vendor folder, which
  `install` and every service start already create and lock with these rules (users read and run), so the default
  needs no new folder handling: library files go to `%ProgramData%\ITKJ\Library`, beside `Endpoint Agent`. The
  service's start-up check looks only at the vendor folder itself and inside `Endpoint Agent`, so what the MSP keeps
  in the IT folder can never stop the service. A custom IT folder may not be `Endpoint Agent` or inside it.
- **Q2. Per-client folder:** one setting, which a client's settings page can override.
- **Q3. Who may upload, replace, and delete:** Administrators, plus any custom role given **Manage the file
  library**. The built-in Technician role does not get it.
- **Q4. Largest file:** 4 GiB.
- **Q5. Zip archives:** allowed, with the choice to unpack them and where (12.1).
- **Q6. VirusTotal:** yes. With a key set, each new version's SHA-256 is looked up (never the file), and making a
  flagged version current asks first.

### 12.1 Zip archives

A library file whose name ends in `.zip` has a setting **On devices**:

- **Keep the zip** (default): delivered as one file, like any other.
- **Unpack it into the library**: `<IT folder>\Library\<folder name>\` (folder name defaults to the zip's name
  without `.zip`; unique like file names).
- **Unpack it into another folder**: a path the technician types, with the IT folder's rules (8) plus: not inside
  `Library`, and not the same as, inside, or around another library file's folder.

Rules for an unpacked archive:

- **At upload** the server reads the archive and refuses it when an entry has an absolute path, a drive, `..`, `:`, a
  device name, a name ending in a dot or space, a control character, or a link; when two entries differ only by case;
  when an entry is encrypted or compressed other than stored or deflate; over 20,000 entries; over 16 GiB unpacked;
  or a relative path over 200 characters. The file page lists what the archive holds.
- **On the device** the agent downloads the zip, checks its SHA-256, and checks every entry against the same rules
  again while unpacking into a new folder beside the destination, with the folder rules set before anything is
  written. It records each unpacked file's size and SHA-256 in its own data folder (closed to users), swaps the new
  folder in by rename, deletes the old one, and deletes the zip.
- **The destination belongs to the library.** The agent unpacks only into a folder that does not exist yet or that it
  made itself; any other existing folder is never touched, and the device reports why. Missing parents are created
  with the folder rules; an existing parent must pass the trust check (no standard user can rename or change it).
  Each new version replaces the whole folder, so a tool must keep its own data elsewhere (the IT folder is meant for
  that).
- **Check before use** (5.4) covers every unpacked file: present, unchanged, held open against writing until the job
  ends. Files added beside them are reported, not used, and do not fail the run: only SYSTEM and administrators can
  add them.
- **Script variables** of an unpacked archive hold the folder's path.
- **Uninstall** removes the folders the library unpacked, as recorded by the agent, and parents it created when they
  are then empty.

## 13. Not in this version

- Pinning a policy to a version (staged rollout of a new version to a pilot folder first).
- A second person approving a new version.
- Peer-to-peer or LAN caching between devices.
- Linux and macOS agents.

## 14. Build and verification

On a branch in its own worktree; nothing committed until the maintainer says so. Server: `go vet ./... && go build
./...`, unit tests, and integration tests on `kajigger_features`. Agent: `cargo test --workspace`, plus the folder rules
and the check before use exercised on Windows. UI: type check, build into a scratch folder, demo, and the browser
preview.
