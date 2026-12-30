# How IT-Kajigger fits together

This page names every part of the system, everyone and everything that acts on it, and every way in, with a link to
the details of each. What an attacker could do with each of them is in [threat-model.md](threat-model.md).

```mermaid
flowchart LR
  tech[Technician's browser] -->|HTTPS| server
  contact[Client contact] -->|HTTPS| server
  subgraph host[Docker host]
    server[Server] --> db[(PostgreSQL)]
    updater[Updater] -->|Docker| server
    server <-->|shared folder| updater
  end
  subgraph device[Managed Windows device]
    agent[Agent] <-->|local pipes| tray[Tray helper]
    agent <-->|local pipe| jit[Admin access module]
    agent --> remote[ITKJ Remote module]
  end
  agent -->|WebSocket, outbound| server
  viewer[ITKJ Remote Viewer] --> relay[Rendezvous and relay servers]
  remote -->|outbound| relay
  server --> netbox[NetBox and other services]
  updater -->|signed releases| github[GitHub]
```

**The server never opens a connection to a device.** The agent connects out and keeps that connection, and everything
the server wants from the device goes through it.

## The parts

| Part | Runs | Does |
|---|---|---|
| Server | In a container, without root. One Go program | Serves the web interface and the API, holds the agents' connections, and runs the background work: monitoring, schedules, billing, email |
| PostgreSQL | In a container, reachable only from the other two | Holds all data. Credentials in it are encrypted with the master key, which is not in it |
| Updater | In a container with access to Docker, which amounts to root on the host | Checks the signature of a release, backs up, replaces the server, and rolls back. Takes the backups. Opens no port |
| Web interface | In the technician's browser | Everything technicians, client contacts, guests, and people asking for support see |
| Agent | On each device, as the service `ITKJEndpointAgent` under SYSTEM | Carries out jobs and policies, and reports the device's state |
| Tray helper | On each device, in each signed-in user's session | Sends the user's help requests, shows messages, and takes desktop previews |
| Admin access module (optional) | On each device: two services under SYSTEM, a program in the user's session, and two Windows sign-in providers | Gives a user administrator rights for one approved task, and takes them back |
| ITKJ Remote module (optional) | On each device, as a service | Shows and controls the screen for a technician's session |
| ITKJ Remote Viewer | On the technician's or guest's computer | The other end of that session |
| ITKJ Remote Support | On the computer of someone without an agent, as that user | One support session. It installs nothing |
| Rendezvous and relay servers (optional) | In containers, on the same host or another one | Bring the two ends of a session together, and pass its encrypted traffic on when they cannot reach each other |

## Who acts on it

| Who | Signs in with | Can |
|---|---|---|
| Administrator | A password and an optional second factor, or single sign-on | Everything |
| Technician | The same | What the role allows, for the clients the account is limited to: run scripts, open remote sessions, see credentials, work on tickets and invoices |
| A program with an API key | The key | What its owner can, except for the actions kept for people, such as opening Ghost Shell |
| Client contact | A link sent by email, or a password | Open and follow tickets. Managers and billing contacts also see invoices and quotes |
| Someone with an invoice or quote link | The key in the link | See and pay that invoice, or accept that quote |
| Guest | The key in a link a technician made | See or control one device until the link ends |
| Someone asking for support | A code from a technician | Let that technician onto their own computer |
| User of a managed device | Their Windows session | Ask for help, and ask for admin access |
| Agent | The device key it got when it enrolled | Get that device's jobs and policies, and report as that device |
| Host operator | An account on the Docker host | Install, configure, and restore the server. Whoever has this controls everything |
| Maintainer | The release key and the GitHub account ([GOVERNANCE.md](../GOVERNANCE.md)) | Publish releases. No access to any installed server |

## What happens when

**A device joins.** The installer sends the client's deployment ID to the server and gets a device key. With manual
approval, the default for new servers, the device then waits until a technician accepts it
([agent-protocol.md](agent-protocol.md), section 1).

**A technician runs a script.** The server checks the technician's role and clients, records the action in the audit
log, and sends the script to the agent as a job. The agent runs it as SYSTEM or as the signed-in user and sends the
output back ([agent-protocol.md](agent-protocol.md), section 3).

**A policy changes.** The server works out what applies to each device and sends it. The agent applies it and reports
what it could not do ([agent-protocol.md](agent-protocol.md), sections 4 and 16).

**A technician takes control of a screen.** The server sets a password on the device for that one session, and gives
the viewer the password and a signed token. The rendezvous server lets the viewer reach the device only with the
token. The session is encrypted between the two ends ([remote-access.md](remote-access.md)).

**A user asks for administrator rights.** The module sends the request through the agent. A rule or a person approves
it, and the server signs a grant for that task, on that device, for a limited time. The module checks the signature,
gives the rights, and takes them back afterwards ([jit-admin.md](jit-admin.md)).

**A client reports a problem.** By email, in the portal, or from the tray, it becomes a ticket. Answers go out by
email and show in the portal ([api/psa.md](api/psa.md)).

**A new version comes out.** The server finds it on GitHub. An administrator starts the update, and the updater checks
the signature, takes a backup, and replaces the server ([self-update.md](self-update.md)). Then the agents update, a
pilot group first if the administrator chose one, and only to builds signed by a publisher their server named.

## Ways in

Everything that accepts input from outside, and where it is described. The server listens on ports 8080 (HTTP) and 443
(HTTPS), unless its settings say otherwise.

| Interface | Used by | Needs | Described in |
|---|---|---|---|
| Web API, `/api/v1` | Web interface, scripts, integrations | A session, or an API key as `Authorization: Bearer` | [api](api): [psa](api/psa.md), [billing](api/billing.md), [rmm](api/rmm.md), [jit](api/jit.md), [netbox](api/netbox.md), [reports](api/reports.md), [system](api/system.md) |
| Sign-in and single sign-on, `/api/v1/auth` | Technicians, identity provider | | [api/rmm.md](api/rmm.md), "Core" |
| Client portal, `/portal` and `/api/v1/portal` | Client contacts | A link or password | [api/psa.md](api/psa.md), "Client portal" |
| Invoice and quote pages, `/api/v1/public` | Customers | The key in the link | [api/billing.md](api/billing.md) |
| Stripe events | Stripe | Stripe's signature | [api/billing.md](api/billing.md), "Payments" |
| QuickBooks Desktop | Intuit's Web Connector | A user name and password made for it | [api/billing.md](api/billing.md), "Accounting sync" |
| Backup results by web request | Backup products | The key in the address | [api/rmm.md](api/rmm.md), "Backups" |
| Backup results by SNMP trap (off until set up) | Backup products, directly or through an agent | A community, or the agent's device key | [api/rmm.md](api/rmm.md), "Backups"; [agent-protocol.md](agent-protocol.md), section 12 |
| Email to the ticket and backup mailboxes | Anyone | | [api/psa.md](api/psa.md), "Ticket email" |
| Agent connection, `/agent/v1` | Agents, installers | The device key, or a deployment ID to enroll | [agent-protocol.md](agent-protocol.md), sections 1, 2, and 6 |
| Remote session reports, `/remote/v1` | ITKJ Remote module, rendezvous server | A credential made for the device | [api/rmm.md](api/rmm.md), "Remote access" |
| Guest page, `/guest` | Guests | The key in the link | [api/rmm.md](api/rmm.md), "Remote access" |
| Support page, `/support` | People asking for support, ITKJ Remote Support | A code | [api/rmm.md](api/rmm.md), "Remote access" |
| Rendezvous and relay, TCP 21115-21117 and UDP 21116 | ITKJ Remote modules and viewers | A session token, to reach a device | [remote/server/README.md](../remote/server/README.md) |
| Viewer links, `itkj-remote-viewer:` | Web interface, guest page | | [agent-protocol.md](agent-protocol.md), section 9 |
| Agent's command line | Administrators of a device | Administrator rights, for most commands | [agent/README.md](../agent/README.md#command-line) |
| Local pipes on a device | Tray helper, admin access module | The caller's Windows account | [agent-protocol.md](agent-protocol.md), section 7; [jit-admin.md](jit-admin.md), section 3 |
| Server's command line, `kajigger` | Host operator | Access to the container | [self-update.md](self-update.md), [https.md](https.md) |
| Install script, `.env`, and Compose files | Host operator | An account on the host | [README.md](../README.md#install), [deploy/.env.example](../deploy/.env.example) |
| Folder shared with the updater | Server | The container's own volume | [self-update.md](self-update.md), section 4 |

## What it connects to

The server and the updater contact these. All but the first are used only if an administrator sets them up, or uses
the feature.

| Service | For |
|---|---|
| GitHub and its container registry | Looking for new releases, once a day unless turned off, and downloading them |
| NetBox | Reading and writing network documentation |
| Microsoft 365, Google, or any SMTP and IMAP server | Sending and receiving email |
| An OpenID Connect provider | Single sign-on |
| Stripe | Payments |
| QuickBooks Online, Xero | Accounting |
| Let's Encrypt or another certificate authority, and Cloudflare | HTTPS certificates |
| Azure Artifact Signing, and a time-stamping service | Signing the Windows programs a server hands out |
| VirusTotal | Looking up the hash of a program in an admin access request. The program itself is never sent |
| The Chocolatey community repository | Looking up packages |
| Registries for domain names, and the sites themselves | Expiry dates of domains and certificates |
| Teams, Slack, or any webhook | Alerts |
| S3-compatible or SFTP storage | Encrypted copies of backups |

Devices contact their server, the rendezvous and relay servers, Windows Update, and the package sources their policy
names.
