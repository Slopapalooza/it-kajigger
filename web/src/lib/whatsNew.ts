// What's new: the notes each technician sees once after the server is updated to a release with new features.
//
// Add an entry for every release that brings something technicians or administrators will notice, newest first,
// with the release's exact version. A release without an entry shows nothing. Keep it short: a title and one or two
// sentences per feature, and only the features someone would act on.

export type WhatsNewItem = {
  title: string;
  body: string;
  /** A page in the app to open, and its link text. */
  to?: string;
  link?: string;
  /** Only administrators see it (instance settings, policies, rollouts). */
  admin?: boolean;
};

export type WhatsNewRelease = { version: string; items: WhatsNewItem[] };

export const WHATS_NEW: WhatsNewRelease[] = [
  {
    version: "0.1.24",
    items: [
      {
        title: "Say which reverse proxy the server believes",
        body: "Unless told otherwise, the server believes the client address and https that any private address reports in forwarding headers, which also lets clients Docker hands over from its bridge gateway choose them. In the deployment's .env, set KAJIGGER_TRUSTED_PROXIES=none when no reverse proxy is in front, or the proxy's address when it runs on another host, then run docker compose up -d. The server log warns the first time it believes such a header without that setting.",
        admin: true,
      },
      {
        title: "Hosts with SELinux: check that the new updater runs",
        body: "On Red Hat Enterprise Linux, Rocky, Alma, or Fedora with SELinux on, the updater of earlier releases may fail to hand over to its new version. If docker compose ps shows the updater still on an older image after this update, run docker compose up -d once in the deployment folder. From this release on the hand-over runs with the updater's own settings, and Server updates says so if one does not finish.",
        to: "/admin/updates",
        link: "Open Server updates",
        admin: true,
      },
    ],
  },
  {
    version: "0.1.23",
    items: [
      {
        title: "Send email through Microsoft 365 or Google Workspace",
        body: "Outgoing email can now go through Microsoft 365 or Google Workspace instead of SMTP, so it keeps working when a tenant turns off password sign-in for SMTP, as Exchange Online does by default from January 2027. Microsoft 365 signs in with a certificate IT-Kajigger makes and is limited to one mailbox; send a test before you switch. SMTP keeps working as before.",
        to: "/admin/settings?tab=email",
        link: "Open Outgoing email",
        admin: true,
      },
      {
        title: "Certificates for Microsoft 365 ticket mailboxes",
        body: "A Microsoft 365 ticket mailbox can sign in with a certificate instead of a client secret. A new certificate is used only once a test with it works, and the alert channels hear 30 days before one expires. Email alert channels can now send through the outgoing email settings too.",
        to: "/admin/ticket-email",
        link: "Open Ticket email",
        admin: true,
      },
    ],
  },
  {
    version: "0.1.22",
    items: [
      {
        title: "Remote support with a code",
        body: "Help someone on a computer IT-Kajigger does not manage, such as a home PC. Support code on Remote sessions, or Remote support code on a ticket, makes a code that works for 24 hours. The person downloads ITKJ Remote Support from your support page, enters their name and the code, and shows up under Waiting for support; click Connect and they accept on their screen.",
        to: "/remote-sessions",
        link: "Open Remote sessions",
      },
      {
        title: "Turn on remote support",
        body: "Support codes stay off until an administrator turns them on under Remote access, which also says what people outside your network need to reach the support page. Technicians need the permission Give remote support with a code.",
        to: "/admin/remote-access",
        link: "Open Remote access",
        admin: true,
      },
    ],
  },
  {
    version: "0.1.21",
    items: [
      {
        title: "Restore a server backup, or roll an update back",
        body: "Restore any server backup from Server backups: you see what is lost and which version comes back, and a fresh backup is taken first so it can be undone. The newest update in Server updates > History can be rolled back the same way. Agents come back by themselves; the few that need a look are listed on Server backups.",
        to: "/admin/server-backups",
        link: "Open Server backups",
        admin: true,
      },
      {
        title: "Off-host copies of server backups",
        body: "Each nightly backup can now be copied to S3-compatible storage or an SFTP server, encrypted with the master key, with its own retention, so losing the host no longer loses the backups. Any backup can also be downloaded as the same encrypted archive.",
        to: "/admin/server-backups",
        link: "Set up off-host copies",
        admin: true,
      },
      {
        title: "Rebuild a lost server from a backup",
        body: "A new IT-Kajigger server can be set up from an off-host copy or a downloaded backup on its first-run page: upload the archive or copy it to the server, enter the old master key, and the data and accounts come back. Keep the master key somewhere other than the server.",
        admin: true,
      },
    ],
  },
  {
    version: "0.1.20",
    items: [
      {
        title: "Invite a guest to remote control",
        body: "Let someone outside the company, such as a software vendor's support, see or control one device: Invite a guest on the device's page makes a link that works until it expires. You choose whether the person at the computer has to accept. Sessions last up to 3 hours unless you pick otherwise, and the guest is warned 15 minutes before the end.",
        to: "/guest-links",
        link: "Open Guest links",
      },
      {
        title: "Turn on guest access",
        body: "Guest links stay off until an administrator turns them on under Remote access, which also says what guests outside your network need to reach the guest page. Each policy can still turn guest links off for its devices.",
        to: "/admin/remote-access",
        link: "Open Remote access",
        admin: true,
      },
    ],
  },
  {
    version: "0.1.19",
    items: [
      {
        title: "Server health",
        body: "See at a glance whether the IT-Kajigger server itself is short of disk space, memory, or CPU, with the fix next to each problem. It also shows what fills the data folder and the database, and whether an update's backup will fit.",
        to: "/admin/server-health",
        link: "Open Server health",
        admin: true,
      },
      {
        title: "Server backups every night",
        body: "IT-Kajigger now backs up its own database and files every night at 02:00 server time, keeps 7 daily, 4 weekly, and 3 monthly backups, and test restores the newest one each week. A failed or missed backup alerts you. Back up by hand with a note, pin the backups to keep, and keep the master key somewhere other than the server.",
        to: "/admin/server-backups",
        link: "Open Server backups",
        admin: true,
      },
      {
        title: "One stuck Chocolatey package no longer blocks the rest",
        body: "When two of a device's Chocolatey packages are out of step, Chocolatey refuses every other install and update there. From agent 0.1.39 the agent updates that pair itself and then installs the rest. When it can't, the failure names the pair to fix or uninstall.",
        to: "/patching",
        link: "Open Patching",
      },
      {
        title: "Fewer Chocolatey downloads turned away",
        body: "Devices behind one internet line now take turns reaching Chocolatey's repository, so the nightly updates no longer all start at once and get turned away (HTTP 429). Devices on the server's own network take turns per client.",
      },
    ],
  },
  {
    version: "0.1.18",
    items: [
      {
        title: "File library",
        body: "Upload an installer, tool, or configuration file once. Devices of the clients you choose keep it in a folder only SYSTEM and Administrators can change, and a script gets its path through a Library file variable after the agent has checked the file. Devices need agent 0.1.38.",
        to: "/file-library",
        link: "Open the file library",
      },
      {
        title: "IT folder",
        body: "Devices create and lock an IT folder once their agent updates to 0.1.38: %ProgramData%\\ITKJ unless you choose another. Library files go in its Library subfolder, and your own tools and logs can sit beside it.",
        to: "/admin/settings?tab=it-folder",
        link: "Open IT folder settings",
        admin: true,
      },
      {
        title: "See when a pending update approves itself",
        body: "An update that waits out its deferral now shows when it auto-approves, on the Patching page and on a device's Patching tab. It approves at that time, so it makes the next install window, even if the device is offline then.",
        to: "/patching",
        link: "Open Patching",
      },
    ],
  },
  {
    version: "0.1.17",
    items: [
      {
        title: "Filter the BitLocker ready list",
        body: "The BitLocker ready list now shows workstations unless you choose Servers or All roles, and says how many servers it leaves out. Filter it by device type and online state, and the Not ready view by what stops BitLocker, such as no TPM or Secure Boot off, with a count for each.",
        to: "/bitlocker?tab=ready",
        link: "Open BitLocker",
      },
      {
        title: "Policies show what they leave unset",
        body: "A setting a policy does not set now reads Not set, with the value the device actually gets, instead of Off. Devices combine the policies of their folders setting by setting, and the Policies page says how.",
        to: "/policies",
        link: "Open policies",
        admin: true,
      },
      {
        title: "Log time for a client from the Time page",
        body: "Log time on the Time page now asks which client the time is for. Time logged for no client is internal and never billed.",
        to: "/time",
        link: "Open time",
      },
      {
        title: "Asked first: old builds, rollouts, and package sources",
        body: "Keeping fewer agent builds, turning on automatic agent updates, removing a Chocolatey package source, and turning off the community repository now ask before they delete builds, start a rollout, or change what devices can install.",
        to: "/admin/agent-updates",
        link: "Open agent updates",
        admin: true,
      },
    ],
  },
  {
    version: "0.1.16",
    items: [
      {
        title: "Failed updates try again",
        body: "A failed update no longer waits for Approve again: the next install window tries it again, up to 3 failures in a row. Only the apps Chocolatey says failed are marked failed, not every app in the run, and updates that failed before this release get their tries too.",
        to: "/patching",
        link: "Open Patching",
      },
      {
        title: "Drag folders into folders",
        body: "On the Devices page, drag a folder onto another folder to move it there, after a confirmation. Dragging selected devices onto a folder now shows how many are moving, and folder counts update on their own as devices enroll.",
        to: "/devices",
        link: "Open Devices",
      },
      {
        title: "Install command skips computers that have the agent",
        body: "The install command from Add a device now leaves a computer that already has the agent alone, so you can run it on every computer, from a logon script for example. To reinstall, tick Reinstall where the agent is already installed: the command then replaces the agent and enrolls it again with this server and deployment ID.",
      },
      {
        title: "Device type icons",
        body: "Each device shows whether it is a laptop, desktop, server, or virtual machine. Agent 0.1.37 tells laptops from desktops by the computer's chassis. Where the type is wrong, choose the right one under Type on the device's Settings tab.",
        to: "/devices",
        link: "Open Devices",
      },
    ],
  },
  {
    version: "0.1.15",
    items: [
      {
        title: "BitLocker ready",
        body: "BitLocker keys is now BitLocker. Its new BitLocker ready tab lists the Windows drives that meet every prerequisite but aren't protected yet, with Turn on BitLocker on each. It also shows which drives can't be turned on yet and why, and which are being encrypted.",
        to: "/bitlocker?tab=ready",
        link: "Open BitLocker",
      },
    ],
  },
  {
    version: "0.1.14",
    items: [
      {
        title: "See which devices are still on a build",
        body: "Click an agent build under Agent updates to list the devices that still run it, and why each one hasn't moved yet, with Update now next to each.",
        to: "/admin/agent-updates",
        link: "Open Agent updates",
      },
      {
        title: "A failed Replace stays on the Software list",
        body: "When Replace with Chocolatey removes the old copy and then can't install the package, the app stays on the device's Software tab as a red row with the reason, Install again, and Clear. Failed installs and uninstalls show the same way. When Chocolatey refuses because two of its packages are out of step, the row says which one to update and offers it.",
      },
      {
        title: "Old agent builds are cleaned up",
        body: "The server keeps the newest 3 agent builds per platform and deletes older ones with their tray builds, unless a policy pins one or its rollout is still in use. Builds a newer rollout replaced show as Superseded instead of rolling out. Change the number under Agent updates.",
        to: "/admin/agent-updates",
        link: "Open Agent updates",
        admin: true,
      },
    ],
  },
  {
    version: "0.1.13",
    items: [
      {
        title: "Pick the backup job from the server",
        body: "A backup monitor that collects with the agent lists the jobs on the chosen device: Veeam Backup & Replication jobs with their type, or SQL Server jobs and databases. Choose the one to watch instead of typing its name.",
        to: "/backups",
        link: "Open Backups",
      },
      {
        title: "Why a backup warned or failed",
        body: "Veeam results say which VM warned or failed and why, and a monitor that watches every job names the job in its status. A collection that reports nothing now says why on the monitor.",
      },
      {
        title: "SQL Server monitoring with read access",
        body: "The SQL Server report script works with the read access its setup grants. Monitors that waited for a first result get it at their next collection.",
      },
      {
        title: "Chocolatey next to another product's copy",
        body: "Agent 0.1.36 installs IT-Kajigger's own Chocolatey on devices where another product's copy of Chocolatey is in the PATH, instead of failing. Update those devices' agent, then try the failed installs again.",
      },
    ],
  },
  {
    version: "0.1.12",
    items: [
      {
        title: "Patching shows what needs you",
        body: "The Patching page lists pending and failed updates by default. Approved updates, which install in their window, are a click away under Status.",
        to: "/patching",
        link: "Open Patching",
      },
      {
        title: "Failed software installs, without the alerts",
        body: "A Chocolatey install that fails no longer opens an alert on each device. Failed installs are listed with the reason on the device's Software tab and in Software inventory, where you can try them again on several devices at once. Alerts already open for them are resolved.",
        to: "/software-inventory",
        link: "Open Software inventory",
      },
      {
        title: "Chocolatey jobs take turns",
        body: "Installs, updates, and scans that reach Chocolatey's repository now start a little apart for devices on the same network, and further apart after the repository turns one away, so it stops refusing downloads when many devices ask at once. A job waiting its turn says when it starts.",
      },
      {
        title: "Chocolatey for Business",
        body: "Upload a Chocolatey for Business license and add your own package sources under Chocolatey packages, with the community repository on or off. Devices put the license in place and use the sources before each Chocolatey job, from agent 0.1.35.",
        to: "/admin/packages",
        link: "Open Chocolatey packages",
        admin: true,
      },
      {
        title: "Copy, move, delete, and edit in the Files panel",
        body: "Ghost Shell's Files panel selects several items at once and copies, cuts, pastes, and deletes them, with progress and Cancel; nothing is ever overwritten. Deleting a folder counts it first and asks you to hold Delete, and folders Windows depends on are never deleted or moved. Text files up to 5 MiB open in an editor with highlighting, which saves only if the file hasn't changed since you opened it. Folder sizes are in Properties. Needs agent 0.1.35; the editor works with earlier agents too.",
      },
      {
        title: "Remote control comes back after a sign-out",
        body: "When the device's user signs out or switches users during a session, ITKJ Remote Viewer reconnects by itself instead of losing the session; the session shows Reconnecting for up to 3 minutes. Sessions are also titled with the device's name instead of its ID. Both need ITKJ Remote 1.5.3-itkj.11.",
        to: "/remote-sessions",
        link: "Open Remote sessions",
      },
      {
        title: "Import credentials from a password manager",
        body: "Bring a client's passwords over from a Bitwarden, 1Password, LastPass, KeePass, Dashlane, Keeper, NordPass, Proton Pass, RoboForm, Zoho Vault, or Enpass export, or from Chrome, Edge, Firefox, or Safari. The preview flags likely duplicates and lets you leave records out before anything is saved.",
        to: "/credentials",
        link: "Open Credentials",
      },
      {
        title: "Agents can update themselves",
        body: "Under Agent updates, Update agents automatically starts each new agent's rollout as soon as a server update brings it: a pilot on 10% of devices for a day, or every device at once. It's off until you turn it on; meanwhile a banner says when devices run an older agent and no rollout has started.",
        to: "/admin/agent-updates",
        link: "Open Agent updates",
        admin: true,
      },
    ],
  },
  {
    version: "0.1.11",
    items: [
      {
        title: "Sort devices by CPU, memory, disk, or updates",
        body: "Click a column on the Devices page to find the busiest, fullest, or least updated devices. Disk sorts by each device's fullest monitored volume, and Updates by pending plus failed updates.",
        to: "/devices",
        link: "Open Devices",
      },
      {
        title: "Devices keeps your place",
        body: "Folders start expanded, and the Devices link on a device page takes you back to the folder and filters you came from.",
      },
      {
        title: "Each app once, and Replace with Chocolatey",
        body: "A device's Software tab shows each app once, with the Chocolatey package that installed it. An app installed twice is flagged, and Replace removes the other install and installs the package again. Software inventory lists every device with an app installed twice. Replace needs agent 0.1.34.",
        to: "/software-inventory",
        link: "Open Software inventory",
      },
    ],
  },
  {
    version: "0.1.10",
    items: [
      {
        title: "Auto approve rules reach every device",
        body: "Severity and category rules now approve updates on devices whose policy doesn't manage Windows updates too. Those devices still don't scan or install on a schedule: install their approved updates from the device, or turn on Manage Windows updates in the policy.",
        to: "/patching?tab=auto-approve",
        link: "Open Auto approve",
      },
      {
        title: "The agent installs on Windows Server 2016",
        body: "Agent 0.1.33 starts on Windows Server 2016 and on Windows 10 before version 1809, where 0.1.32 failed to install. Ghost Shell's terminal still needs Windows 10 1809 or Windows Server 2019, and says so.",
      },
    ],
  },
  {
    version: "0.1.9",
    items: [
      {
        title: "Fewer, clearer alerts for failed updates",
        body: "The Patch failed condition now alerts only for failed updates at or above a severity, Important by default; set it with the slider in each policy. The alert lists each failed update and why it failed. Third-party updates that fail now show as failed on the device, and no longer raise an alert per update run.",
        to: "/policies",
        link: "Open policies",
        admin: true,
      },
      {
        title: "Approve or reject several updates at once",
        body: "Tick updates on the Patching page to approve or reject them together. Status and Severity take several values, and installed and rejected updates stay hidden until you pick them under Status.",
        to: "/patching",
        link: "Open patching",
      },
      {
        title: "Auto approve rules for third-party updates",
        body: "Add a rule for an app from your package list or a search, or for a single KB. The rule lists filter by type, sort by what they approve, and delete several rules at a time.",
        to: "/patching?tab=auto-approve",
        link: "Open Auto approve",
      },
    ],
  },
  {
    version: "0.1.8",
    items: [
      {
        title: "Updates read the same everywhere",
        body: "Windows updates and third-party updates now have the same names, columns, and status badges on a device's Patching tab, the Patching page, and in policies. A device's Patching tab can install, approve, or reject an update in its row.",
        to: "/patching",
        link: "Open patching",
      },
      {
        title: "Policy update settings in one order",
        body: "A policy's Windows updates and Third-party updates sections now read the same way: approval, schedule, restart, exclusions. An All devices policy can pin an agent version.",
        to: "/policies",
        link: "Open policies",
        admin: true,
      },
    ],
  },
  {
    version: "0.1.7",
    items: [
      {
        title: "Auto approve rules from a severity up",
        body: "A rule's severity is now a slider, as in a policy: Important approves Important and Critical updates. Rules can also approve optional and preview updates, and wait their own number of days after release. Rules saved before keep naming one severity.",
        to: "/patching?tab=auto-approve",
        link: "Open auto approve rules",
      },
    ],
  },
  {
    version: "0.1.6",
    items: [
      {
        title: "New Ghost Shell panels come on by themselves",
        body: "Registry and Files are now on in your existing policies, and panels in later releases come on the same way. To keep a panel off, untick it in the policy's Ghost Shell section.",
        to: "/policies",
        link: "Open policies",
        admin: true,
      },
    ],
  },
  {
    version: "0.1.5",
    items: [
      {
        title: "Approve Windows updates by category",
        body: "A policy can approve or hold each kind of Windows update: security updates by severity, rollups, drivers, feature updates, previews, and more. Patch rules can match a category too.",
        to: "/patching",
        link: "Open patching",
      },
      {
        title: "Registry in Ghost Shell",
        body: "Browse, search, and change a device's registry. Every change is recorded with its before and after, and can be undone.",
      },
      {
        title: "Files in Ghost Shell",
        body: "Browse a device's drives, download and upload files, rename, and delete. Every transfer is recorded with its SHA-256.",
      },
      {
        title: "Each signed-in user's printers",
        body: "The Ghost Shell Printers panel now shows the printers a user connected for themselves, with their queues and jobs.",
      },
      {
        title: "Agent 0.1.32",
        body: "The Registry, Files, and user printers features need agent 0.1.32. Start a rollout to move your devices to it.",
        to: "/admin/agent-updates",
        link: "Open agent updates",
        admin: true,
      },
    ],
  },
];

/** "0.1.6" as numbers; null for a version that is not a release ("dev", "demo"). A suffix such as "-rc.1" is ignored. */
export function parseVersion(v: string | undefined | null): number[] | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(v ?? "");
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

export function compareVersions(a: number[], b: number[]): number {
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return 0;
}

/** The releases a technician has not seen: newer than `seen` (all of them when unset) and up to the running version.
 * Each release keeps only the items the technician may see; a release left with none is dropped. */
export function unseenReleases(running: string | undefined, seen: string | undefined, isAdmin: boolean): WhatsNewRelease[] {
  const now = parseVersion(running);
  if (!now) return [];
  const last = parseVersion(seen);
  return visibleReleases(isAdmin).filter((r) => {
    const v = parseVersion(r.version)!;
    return compareVersions(v, now) <= 0 && (!last || compareVersions(v, last) > 0);
  });
}

/** Every release with the items the technician may see, newest first. */
export function visibleReleases(isAdmin: boolean): WhatsNewRelease[] {
  return WHATS_NEW.map((r) => ({ ...r, items: r.items.filter((i) => isAdmin || !i.admin) })).filter((r) => r.items.length > 0);
}
