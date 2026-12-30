# Client export: design plan

Date: 2026-12-29. Status: **built on branch `claude/client-export`; the choices in section 8 are open until it is
merged**. Read against `main` at 680ccf00 (server 0.1.27 alphas).

## 1. What it is

When a client moves to another provider, a technician makes one encrypted file with what IT-Kajigger holds for that
client: passwords, documentation, and files. The page shows the two keys that open it. The file and both keys are
deleted after the number of days the technician chose, 30 at most.

What it is not: a server backup, or an import format for another IT-Kajigger. The reader is the client or the next
provider, with ordinary tools.

## 2. The process

1. Open the client, then Documentation > Client export.
2. Choose how many days to keep it (1 to 30, 7 unless changed) and whether technicians' notes go in. Enter your
   password. Choose **Make export**.
3. The server builds it in the background. The page follows along and lists anything it could not include.
4. Download the ZIP. Show the two keys and copy them.
5. Give the client the file one way and the keys another, for example the file on a USB drive and the keys by phone.
6. When the client confirms that everything opens, choose **Delete now**, or let it expire.

Archiving the client, removing its agents, and changing the passwords your own staff knew stay separate steps. The
export changes nothing about the client.

## 3. What is in the ZIP

```
Harborview Dental export 2026-12-29/
  Read me first.txt
  Passwords.kdbx
  Documentation/
    Overview.md  Contacts.md  Vendors.md  Domains.md  Certificates.md  Licenses.md  Devices.md  Files.md
    Knowledge base/<folder>/<article>.md
    Infrastructure/<Sites, Racks, Prefixes, ...>.md
  Files/
    <folder>/<file>
    Articles/<article>/<file>
    Tickets/<number>/<file>
```

**Passwords.kdbx** has a group for each kind of secret: credentials (with their one-time code seeds and notes),
BitLocker recovery keys, local administrator passwords, license keys, Wi-Fi keys from NetBox, and secret custom fields.
A client that leaves loses its recovery keys if they are not handed over, so they are always in.

**Left out:**

- Archived records.
- What belongs to the provider: tickets and their internal files, billing, purchase receipts, shared articles and
  vendors, scripts, policies, and custom fields hidden from technicians.
- Technicians' notes, unless the technician says yes. They were written for colleagues, and a disclosure cannot be
  taken back; a missing note can be added with a second export. Notes inside a credential always go along, because
  they often hold recovery codes. The comments field of NetBox records counts as notes; their custom fields do not.
- From NetBox: the shared catalog, journal entries, and the change log. Everything with a tenant field is in, and what
  belongs to such a record: interfaces, ports, bays, modules, inventory items, MAC addresses, services, virtual disks,
  terminations, power panels, and the tenant's contact assignments. Those are read by the records they belong to, and
  each one is checked against them again, so a filter that NetBox ignores cannot bring in another client's.

## 4. The two containers

**ZIP** with AES-256 (WinZip AE-2), not 7z. 7-Zip, WinZip, WinRAR, Keka, and PeaZip open both, but only the ZIP format
authenticates each file. Windows Explorer opens neither. The cost: the names of the client, folders, files, and
articles can be read without the key, with sizes and dates. Names of credentials cannot, because they are inside the
vault. Subjects of tickets cannot either: the folder has the number, and `Files.md` the subject.

**KeePass** in the KDBX 4 format, with AES-256 and Argon2id, which current KeePass programs and apps open. One-time
code seeds are stored twice, in the field KeePassXC and the mobile apps read (`otp`) and in the one KeePass reads
(`TimeOtp-Secret-Base32`).

Both writers are ours, on Go's and golang.org/x/crypto's primitives. Go has no maintained library for encrypted ZIP
files, and one for KeePass would be a new dependency that handles every secret. The risk of writing a format is getting
it wrong, so the test is that KeePassXC and 7-Zip open the result.

**Keys.** One per container, 30 characters in six groups (150 random bits), from letters and digits that are not
mistaken for each other when read aloud. They are sealed with the master key like every stored secret, and never
written into the ZIP, the log, or the audit log.

## 5. Life of an export

`queued` > `building` > `ready` > `expired` or `deleted`, or `failed`.

- A worker claims a queued export, writes it to `DATA_DIR/exports` under a random name, and marks it ready. Passwords
  and documents are encrypted before they reach the disk.
- A build interrupted by a restart starts again, three times at most.
- The days count from when it is ready. A sweep every minute deletes the file, clears both keys, and keeps a row that
  says who made the export and when. A download or a reveal checks the time itself, so nothing is handed out between
  the expiry and the sweep.
- The database refuses a row that has keys or a file and is not `ready`.
- The sweep also deletes files no export points at, such as those of a crash.
- Server backups skip `exports`. Otherwise a copy would outlive the expiry by as long as backups are kept. The keys are
  in the database, so a backup has them sealed, next to every other sealed password of the client.
- An export whose file is missing keeps its keys until it expires, and the page says so. The folder can be away for a
  moment (a volume that is not mounted), and the keys still open a copy that was downloaded. Deleting them would make
  that copy useless.
- A server makes one export at a time, so a large client holds up the next one. The vault, the articles, and the NetBox
  records are held in memory while it is made; stored files are not.
- One export per client at a time. An export that would leave less than 2 GiB free on the server does not start.

## 6. Who may do it

- A new permission, **Export clients** (`clients.export`). Only administrators have it until they give it to a role.
  It reveals everything stored for a client, including what the role does not otherwise show, and its description says so.
- Making an export asks for the technician's password, like making an API key does. A stolen session is not enough.
- API keys can list exports, and nothing else.
- The download is refused when another site's page starts it, so a link cannot make a technician download an export.
- A technician limited to some clients can export only those.
- Single company mode does not have it: there is no client to hand over.
- The audit log records making, downloading, showing the keys, deleting, and expiry.

## 7. Parts

| Part | Where |
|---|---|
| KeePass writer | `server/internal/kdbx` |
| Encrypted ZIP writer | `server/internal/aeszip` |
| Export, worker, and API (`/client-exports`) | `server/internal/clientexport` |
| NetBox records of a client | `server/internal/netbox/export.go` |
| Table `client_exports` | migration `0336_client_exports.sql` |
| Page, and its demo data | `web/src/pages/psa/ClientExport.tsx`, `web/src/demo/data/clientExport.ts` |
| Guide for technicians | `docs/client-export.md` |

## 8. Choices to confirm

| # | Choice | Instead |
|---|---|---|
| E1 | ZIP, with readable file names | 7z, which hides names and authenticates nothing |
| E2 | Technicians' notes stay out unless chosen | In unless chosen |
| E3 | Files clients can see on their tickets are included; the tickets are not | Tickets as Markdown too, or no ticket files |
| E4 | Only administrators can export at first | Also the Technician role |
| E5 | 7 days unless changed | Any number up to 30 |
| E6 | Showing the keys is audited but does not ask for the password again | Ask each time |
