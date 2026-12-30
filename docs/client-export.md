# Client export

When a client moves to another provider, make one encrypted file with what IT-Kajigger holds for them: passwords,
documentation, and files. The server deletes the file and the keys that open it after the number of days you choose.

## Hand a client over

1. Open the client, then **Documentation > Client export**.
2. Choose how many days to keep the file, 1 to 30. It is 7 unless you change it, and the days count from when the file
   is ready.
3. Enter your password and choose **Make export**. You can leave the page while it is made.
4. Read the warnings, if there are any. They name each file or record that could not be included.
5. Choose **Download ZIP**, then **Show both keys** and copy them.
6. Give the client the file one way and the keys another, for example the file on a USB drive and the keys by phone.
7. When they confirm that everything opens, choose **Delete now**, or let the export expire.

The export changes nothing about the client. Remove its agents, change the passwords your staff keeps using elsewhere,
and archive the client separately.

## What is in it

| In the ZIP | Holds |
|---|---|
| `Passwords.kdbx` | A KeePass vault: credentials with their one-time code seeds, BitLocker recovery keys, local administrator passwords, license keys, Wi-Fi keys from NetBox, and secret custom fields |
| `Documentation/` | Markdown files: the knowledge base in its folders, contacts, vendors, domains, certificates, licenses, devices, and the client's NetBox records |
| `Files/` | The files stored for the client, those attached to its articles, and those it can see on its tickets |
| `Read me first.txt` | What the export holds and how to open it |

Left out:

- Archived records.
- Tickets and files attached to internal notes, time, and billing.
- Articles and vendors shared between clients, scripts, and policies.
- Technicians' notes on records, unless you choose Yes for **Include technicians' notes**. They were written for
  colleagues, so read them before you include them. Notes inside a credential always go along, because they often hold
  recovery codes.
- NetBox records that cannot belong to a tenant, such as interfaces and cables. Export those from NetBox.

## Opening it

The ZIP is encrypted with AES-256. Windows cannot open it by itself; 7-Zip can, and so can other programs that support
AES-256 ZIP files. Names of files and articles can be read without the key. What is in them cannot, nor can anything
about the passwords, names included.

The vault opens in KeePass 2, KeePassXC, and phone apps that read KDBX 4. Its key is not the key of the ZIP. The new
owner should set a password of their own once it is open, and change the passwords in it when the move is done.

## Who can make one

The permission **Export clients** decides. Only administrators have it until they give it to a role under
Administration > Roles. It opens everything stored for a client, also what the role does not show
otherwise. A technician limited to some clients can export only those.

Making an export asks for your password, or for a recent sign-in if you use only single sign-on. API keys cannot make,
download, or open exports. The audit log records each export, download, and look at the keys, and when it was deleted.

Single company mode has no clients to hand over, so the page is not there.

## Expiry and backups

At the end of its time the server deletes the file and both keys, and keeps a line that says who made the export and
when. An expired export cannot be brought back; make a new one. Deleting it does not reach copies that were
downloaded.

Server backups never contain the file. A backup taken while the export was there does have its keys, sealed with the
server's master key like every stored password.

If the server's disk would have less than 2 GB left, the export stops and says so.

The design and its reasons are in [plans/client-export.md](plans/client-export.md); the API is in
[api/psa.md](api/psa.md#client-exports-client-exports).
