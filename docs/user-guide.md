# User guide

How to do the everyday work in IT-Kajigger, once the server runs ([Install](../README.md#install)). To try any of this
without a server, use the [demo](https://itkajigger.com/).

Pick a client at the top of the page to see only that client's records, or **All clients** to see everyone's. In
single company mode there are no clients, and the pages about clients and billing are gone. You see the pages your
role allows.

## Actions that can do damage

Read this before you use IT-Kajigger on computers people work on.

| Action | What happens |
|---|---|
| **Running a script** | It runs as SYSTEM unless the script says otherwise, and can do anything to the computer. Try it on one device before you run it on many |
| **Changing a policy** | Every device the policy applies to follows, usually within minutes. **Devices using this policy** shows which ones |
| **Restart** and **Shut down** | They happen right away, and unsaved work is lost. Someone has to turn a device that was shut down back on |
| **Lockdown** | The device loses all network access except IT-Kajigger and its policy's allow list, until you release it |
| **Disk space, Files,** and **Remove profile** in Ghost Shell | What you delete is gone for good. It does not go to the recycle bin |
| **Delete device** | Its inventory, alerts, and job history go with it. Tickets stay |
| **Restoring a server backup** | It replaces everything recorded since that backup was taken |

**Keep the master key somewhere other than the server.** Backups don't contain it, and without it nobody can read the
stored passwords again.

## Clients and devices

**Add a client:** **Clients > New client**.

**Add a device:**

1. Choose **Devices > Add device**, then the client and the folder.
2. Copy the install command.
3. On the computer, open PowerShell as administrator, paste the command, and press Enter. The same command works on
   every computer of that client or folder.
4. If the client approves new devices by hand, choose **Review** on the Devices page and approve it. Until then the
   agent does nothing.

**Set up many devices the same way.** Devices take their settings from policies, which apply to everyone, to one
client, or to one folder. Edit them under **Automation > Policies**: what to alert on, when updates install,
antivirus, remote access, and more. To change Windows settings such as Wi-Fi, browsers, or drives, make a
configuration and add it to a policy ([configurations.md](configurations.md)).

## See what needs attention

The **Dashboard** shows open alerts, threats, failed updates, and tickets. **RMM > Alerts** lists every alert:

- **Acknowledge** says that someone is on it.
- **Create ticket** turns it into a ticket.
- **Resolve** closes it.

To get alerts by email, Microsoft Teams, Slack, or webhook, add a channel under **Administration > Alert
notifications**.

## Install updates

**RMM > Patching** lists the Windows updates and the third-party updates your devices need. **Approve** installs an
update in each device's next install window. **Reject** keeps it off. To decide once for updates that come later, use
the **Auto approve** and **Blocked** tabs.

When an update fails, the device's **Patching** tab says why and what to do about it.

## Work on a device

Open it from **Devices**. If it is offline, a script or an action waits and starts when the device reconnects.

- **Run script** runs one from your library. For many devices at once, choose **Run on devices** under
  **Automation > Scripts**. To repeat it, make a task under **Automation > Scheduled tasks**.
- **Remote control** opens the device's screen. The first time, the dialog offers the viewer to install. Depending on
  the policy, the person at the device has to accept. It needs the remote access servers
  ([remote-access.md](remote-access.md), "Setting it up").
- **Ghost Shell** opens services, processes, event logs, files, the registry, and a terminal in your browser, without
  disturbing the person at the device.
- **Actions** holds scans, updates, restarts, maintenance mode, and lockdown.

**Someone needs administrator rights?** They ask from their computer, and you approve that one request under **Admin
access > Requests** ([jit-admin.md](jit-admin.md)).

**A threat was found?** **RMM > Antivirus > Threats** lists it, with actions to quarantine or remove it. If it may
spread, put the device in lockdown first.

## Tickets and time

1. Choose **Service Desk > Tickets > New ticket**. Tickets also come in by email once a mailbox is set up under
   **Administration > Ticket email**, and from the portal and the agent's tray icon.
2. Write a **Public reply** to answer the client, or an **Internal note** that only technicians see. Check which one
   is selected before you send.
3. Record your time with the reply, with **Timer**, or with **Log**.
4. Choose **Resolve** when the work is done.

**Service Desk > Time** shows your week.

## Bill the work

1. **Billing > Unbilled work** collects time and materials that no invoice has yet. Choose **Invoice selected** for
   one client, or **Bill everything**.
2. Check the draft under **Billing > Invoices**, then choose **Send**.
3. Choose **Record payment** when the money arrives. Online payments record themselves.

For work billed every month, make an agreement under **Billing > Agreements**. To send invoices to your accounting
program, see [accounting-setup.md](accounting-setup.md).

## Passwords and documentation

- **Documentation > Credentials** stores passwords. **Reveal** shows one and records who looked. **Import** reads the
  exports of password managers and browsers.
- **Documentation > Knowledge base** holds your articles. An article can be shared in the client portal.
- **Documentation > Domains** and **Certificates** track when each one expires.

**A client leaves?** [client-export.md](client-export.md) says how to hand over their data.

## Give people access

**Clients:** open the contact under **Documentation > Customer contacts** and choose **Invite to the client portal**.
They get a sign-in link by email.

**Technicians:** **Administration > Technicians > New technician**. Give each one the role they need, and only the
clients they work for. A technician with access to every client can run a script on every device.

**Yourself:** turn on two-factor sign-in under **My account**, and ask every technician to do the same. Nothing forces
them to, unless your single sign-on does.

## Keep the server healthy

- **Administration > Server backups:** a backup runs every night and stays on the server's own disk. Set up off-host
  copies, or losing that disk loses the backups too.
- **Administration > Server updates:** read the release notes, then choose **Update now**. The server backs itself up
  first and goes back to the old version if the new one does not start.
- **Administration > Agent updates:** a new agent version waits here until you start its rollout, or goes out by
  itself if you choose that. **Pilot first** tries it on a tenth of the devices for a day.

More: [self-update.md](self-update.md) for updates and backups, [https.md](https.md) for certificates, and
[threat-model.md](threat-model.md) for what an attacker could do and how to limit it.

## Something is wrong

[CONTRIBUTING.md](../CONTRIBUTING.md#report-a-bug) says how to report a bug, and [SECURITY.md](../SECURITY.md) how to
report a security problem privately.
