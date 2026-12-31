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
    version: "0.1.28",
    items: [
      {
        title: "Arrange your dashboard",
        body: "Customize on the dashboard moves, resizes, adds, and removes cards. The page of a client has its own layout, which counts for every client. Your layouts follow you to every browser you sign in with.",
        to: "/",
        link: "Open the dashboard",
      },
      {
        title: "More cards to choose from",
        body: "Among them: your own, late, and unassigned tickets, tickets opened and closed per day, your logged time, unbilled time, disks almost full, devices to approve, backup problems, agent versions, and a client's contacts.",
      },
      {
        title: "Set the dashboard technicians start with",
        body: "While you arrange a dashboard, the menu beside Reset to default makes your layout the default. Technicians who arranged their own keep it.",
        admin: true,
      },
      {
        title: "See which devices run an old agent",
        body: "On Agent updates, a version under Versions in use opens the devices that run it, also when its build is no longer on the server. One button lists every device that is behind. Needs attention drops a device once it runs the version that failed or a newer one.",
        to: "/admin/agent-updates",
        link: "Open Agent updates",
      },
      {
        title: "Request administrator access from the UAC prompt",
        body: "Where a policy turns it on, it now works on Windows 10 and 11, also on PCs joined to a domain. It is not acceptance tested on any Windows version yet, so try it on a few devices first. Device support shows where it can be used, and why not elsewhere. Needs agent 0.1.52.",
        to: "/jit/capabilities",
        link: "Open Device support",
      },
      {
        title: "UAC prompts beside other sign-in add-ons",
        body: "Remote support tools often add their own sign-in option to Windows, which keeps UAC prompt requests off on a device. A new setting under UAC prompts in the admin access settings can allow them, for all clients or for one.",
        to: "/jit/settings?tab=prompts",
        link: "Open the settings",
        admin: true,
      },
      {
        title: "Excuse one failing part of a configuration",
        body: "Acknowledge now asks whether to excuse the failure from compliance. With Yes and a reason, a device is no longer marked not compliant only because Windows refuses, say, to turn off News and Interests. If the part fails for another reason, the device shows again.",
        to: "/configurations",
        link: "Open Configurations",
      },
      {
        title: "Excused devices no longer come back by surprise",
        body: "An excuse from a compliance check never ends unless you choose a last day, which must now be after today. Once one has ended, the device says so, with its reason, and Excuse again renews it.",
        to: "/compliance",
        link: "Open Compliance",
      },
    ],
  },
  {
    version: "0.1.27",
    items: [
      {
        title: "See why a Windows update fails, and repair it",
        body: "A device's Overview shows each Windows update that fails with its error code, the likely cause, and what to do, with a button for the repair. In the Windows updates section of a policy, repairs can also run by themselves. Needs agent 0.1.51.",
        to: "/policies",
        link: "Open Policies",
      },
      {
        title: "See what uses the space on a drive",
        body: "Disk space in a device's Ghost Shell measures a drive or a folder and shows the largest folders and files, which you can delete there. It also empties temporary folders and the recycle bin. Needs agent 0.1.51.",
      },
      {
        title: "Disk space without waiting for a scan",
        body: "Devices keep their finished disk space scans, so Disk space opens with the last one. A scan every night at about 3:00 keeps it current; the Ghost Shell section of a policy sets the time, or turns it off. The results stay on the device. Needs agent 0.1.51.",
      },
      {
        title: "Make folders and text files on a device",
        body: "Files in a device's Ghost Shell has buttons for a new folder and a new text file. The file can have any extension, or none, and opens in the text editor. New folders need agent 0.1.51.",
      },
      {
        title: "Remove old user profiles",
        body: "The folders in C:\\Users show whose they are and when they were last used, in Files and in Disk space. Remove profile deletes a profile that nobody needs anymore, with everything in it; the account stays. Needs agent 0.1.51.",
      },
      {
        title: "Turn off Microsoft services that slow devices down",
        body: "Background activity in a configuration turns off Microsoft services and scheduled tasks that keep the disk or processor busy, such as the compatibility and inventory scans, Windows Error Reporting, and SysMain. Each one is its own choice, and removing the configuration puts back what it changed. Needs agent 0.1.51.",
        to: "/configurations",
        link: "Open Configurations",
      },
      {
        title: "Find a setting in a configuration",
        body: "Type what you are looking for above the list of sections, for example USB or telemetry, and only the sections that have it stay.",
      },
      {
        title: "Acknowledge a configuration that cannot apply",
        body: "When part of a configuration cannot work on a device, such as BitLocker without a TPM, choose Acknowledge next to the failure. It stops counting as failed and closes its alert, and shows again only if it fails for another reason.",
      },
      {
        title: "Turn BitLocker on for a device that is offline",
        body: "Turn on BitLocker now also works for a device that is offline, once its last report passed every check: the request waits up to 30 days and starts when the device is back. The agent checks everything again first, and the recovery key is still stored before anything is encrypted. A drive whose BitLocker protection is suspended shows under BitLocker ready with Resume protection.",
        to: "/bitlocker?tab=ready",
        link: "Open BitLocker ready",
      },
      {
        title: "See whether anyone is using a device",
        body: "A device's Overview says how long nobody had used it at its last check-in, next to the desktop preview and under Device information. Needs agent 0.1.51.",
      },
      {
        title: "Chocolatey problems that repair themselves",
        body: "One damaged package file in Chocolatey used to stop every install and update on a device. The agent now repairs it, and checks that Chocolatey works before it removes an old version. When an installer fails, the job says why. Needs agent 0.1.51.",
      },
      {
        title: "Chocolatey through a proxy",
        body: "For devices that reach the internet only through a proxy, a policy can set its address and port under Third-party updates. Chocolatey then uses it for every install and update. A proxy that asks for a user name and password does not work. Needs agent 0.1.51.",
        to: "/policies",
        link: "Open Policies",
        admin: true,
      },
      {
        title: "Hand a client over to another provider",
        body: "Documentation › Client export makes one encrypted ZIP with a client's passwords as a KeePass vault, its documentation as Markdown, and its files. The page shows the keys that open both. The file and the keys are deleted after the days you choose, 30 at most. Give a role the Export clients permission to let technicians make one.",
        to: "/client-export",
        link: "Open Client export",
        admin: true,
      },
      {
        title: "Decide when failed updates pause an agent rollout",
        body: "Agent updates now has a setting for how many failed devices pause a rollout, also for rollouts that start on their own, or to never pause one. It stays at 2 devices until you change it. Devices that could not download the update, for example because they could not reach the server, no longer count.",
        to: "/admin/agent-updates",
        link: "Open Agent updates",
        admin: true,
      },
    ],
  },
  {
    version: "0.1.26",
    items: [
      {
        title: "Update the agents soon after the server",
        body: "Configurations and several fixes work only once a device has the new agent 0.1.47, among them scripts that read custom fields, reinstalling without a question, a repair for Chocolatey's folder, and a Microsoft Defender that is switched off. Older agents go on as before.",
        to: "/admin/agent-updates",
        link: "Open Agent updates",
        admin: true,
      },
      {
        title: "Configurations",
        body: "Bundle Wi-Fi networks, browser settings (Chrome, Edge, Brave, and Firefox), and a taskbar layout under one name in Automation › Configurations, then add the bundle to a policy or a single device. Devices apply it, put it back within the hour when something changes it, and undo it when it is removed. The device page's Configurations tab shows how each one and each of its parts is doing. Needs agent 0.1.47.",
        to: "/configurations",
        link: "Open Configurations",
      },
      {
        title: "Security baselines, pilots, and report only",
        body: "A new configuration can start from a ready-made baseline for workstations, servers, browsers and Office, or the desktop. It can turn BitLocker on wherever a device is ready and keep Windows Firewall on. Try a change on some devices before it reaches the rest, or have devices only report what differs.",
        to: "/configurations/new",
        link: "New configuration",
      },
      {
        title: "Compliance",
        body: "RMM › Compliance lists which devices meet your security requirements: encryption, firewall, antivirus, updates, a supported version of Windows, and their configurations. Each device shows what it is missing. Excuse a device with a reason when it cannot meet one, and print Security compliance under Reports for an audit or an insurance form.",
        to: "/compliance",
        link: "Open Compliance",
      },
      {
        title: "Group Policy settings without a domain",
        body: "Import Microsoft's administrative templates once, or a software vendor's, then pick any of their settings by name in a configuration.",
        to: "/admin/policy-templates",
        link: "Open Policy templates",
        admin: true,
      },
      {
        title: "Refresh policy",
        body: "Devices get policy changes as soon as you save them. When you fixed something on a device and don't want to wait for its next check, choose Refresh policy in the device's menu, for selected devices under More, or for every online device under Devices using this policy in a policy. They apply everything again now, and BitLocker is tried without the wait after a failure.",
        to: "/policies",
        link: "Open Policies",
      },
      {
        title: "You stay signed in while you work",
        body: "You are signed out after 12 hours without using IT-Kajigger, no longer 12 hours after you signed in. Choose another time, from 15 minutes to 7 days, in Settings.",
        to: "/admin/settings?tab=sign-in",
        link: "Open Settings",
        admin: true,
      },
      {
        title: "Name devices by their type",
        body: "The name pattern in a configuration takes {type}: LAPTOP, DESKTOP, TABLET, SERVER, or VM, and {type:3} for the first three letters. Tablets are a type of their own once a device has agent 0.1.47.",
        to: "/configurations",
        link: "Open Configurations",
      },
      {
        title: "Some failing software updates fix themselves",
        body: "Chrome's package often refuses a new version for a day or two, because Google already replaced the file. The agent now installs that file when Google signed it, and does the same for other packages whose publisher it can confirm. It also installs packages whose script looks for an installer under the wrong name, and installs a package that is a Windows app for all users of the device. This needs agent 0.1.47.",
        to: "/patching",
        link: "Open Patching",
      },
      {
        title: "Clients with two or more agreements: check past invoices",
        body: "Hours that one of several agreements includes could lose their cover later and go on an automatic invoice. That no longer happens. Hours that are not billed yet are covered again where that is certain; the rest waits under Unbilled work, and the activity feed says how much for each client. Please look through past invoices of these clients for hours an agreement includes.",
        to: "/unbilled",
        link: "Open Unbilled work",
        admin: true,
      },
      {
        title: "Ending an agreement keeps the days that are paid for",
        body: "When you set an agreement to Ended, the form fills in the last day that is invoiced, or today if that is later, and you can choose another. Labor up to that day stays covered. Agreements shows how many ended ones still have a later end date: open them and check the date.",
        to: "/agreements",
        link: "Open Agreements",
        admin: true,
      },
      {
        title: "Reinstalled computers wait for your decision",
        body: "A computer that enrolls as a device you already have, and cannot prove that it is the same one, waits until you accept it, reject it, or add it as a separate device. The device's page shows what differs. The new agent proves it by itself, so update agents before you reinstall many of them. Run itkj-agent uninstall --forget before you make a disk image of a computer that had the agent.",
        to: "/devices",
        link: "Open Devices",
      },
      {
        title: "Backup monitors follow each job",
        body: "A monitor that takes several jobs now lists each one and is as healthy as its worst. A failed job keeps its alert until that job succeeds, so failures that another job's success used to cover can show up now. Open the monitor to give a job its own due time or to remove one that was renamed or retired. Backup copy jobs of Veeam Backup & Replication report their runs now; until now none were found. Scripts you installed for SQL Server on a named instance, or for Veeam Agent for Linux, may need the new version from the monitor's Setup tab.",
        to: "/backups",
        link: "Open Backups",
      },
      {
        title: "Antivirus reports have an age",
        body: "When a device stops reporting its antivirus, its pages say so instead of showing the last state as protected, and the Antivirus health condition raises an alert. Devices whose Defender was off before this update show as not known until their agent is updated.",
        to: "/antivirus",
        link: "Open Antivirus",
      },
      {
        title: "Patch compliance counts only what is known",
        body: "Security updates that Microsoft did not rate count as Important, and devices without a full search for updates in the last 30 days are listed as not known. Your percentage may be lower than before. When Windows Update or a package source does not answer, a device keeps its approvals and rejections, and its Patching tab says what happened.",
        to: "/patching",
        link: "Open Patching",
      },
      {
        title: "Scripts read custom fields again",
        body: "Scripts and script checks on devices with custom field values run again and get the values once the agent is updated. A secret field goes only to scripts that have its variable's name in their text. A check that could not run opens a minor alert with the reason instead of being judged.",
        to: "/scripts",
        link: "Open Scripts",
      },
      {
        title: "NetBox 4.4.8 or later for a client's interfaces",
        body: "A client's NetBox lists show only that client's records and no longer apply NetBox's saved filters. With a NetBox older than 4.4.8, a client's interfaces, ports, bays, inventory items, and virtual chassis are not shown until you update it, best to 4.5 or later. Test the connection to see whether yours is new enough.",
        to: "/admin/netbox",
        link: "Open NetBox integration",
        admin: true,
      },
      {
        title: "Remote sessions share the clipboard only with the window in front",
        body: "With several sessions open, what you copy goes to the session you are working in, not to all of them. A copy from another program, such as a password manager, goes to each session you bring to the front, so select the right session first, then copy the password and go back to it. After you close a session you worked in, copy again for the next one. Install the new ITKJ Viewer to get this.",
      },
    ],
  },
  {
    version: "0.1.25",
    items: [
      {
        title: "Self-signed HTTPS certificates",
        body: "For a lab or an internal network without a certificate from a CA, Create self-signed under Administration › HTTPS makes one for the server's names and uses it right away. Download it from the list and install it as a trusted root on each computer that connects: browsers warn and agents stay on http until it is.",
        to: "/admin/https",
        link: "Open HTTPS",
        admin: true,
      },
      {
        title: "Failed updates keep trying",
        body: "A Windows or third-party update that fails to install no longer stops after 3 failures and waits for Approve again. The install windows keep trying it: every window for the first 3 failures, then after 2 days, 4 days, and then once a week. Each failed update shows how often it failed, when, and when it tries next; reject it to stop the tries. Updates that had stopped try again in their next install window.",
        to: "/patching",
        link: "Open Patching",
      },
      {
        title: "Alpha update channel for test servers",
        body: "Server updates › Update settings › Releases now offers an alpha channel: test builds that can come several times a day, checked for every hour. Use it on a test server to try fixes before they reach the stable channel. Stable servers are not affected.",
        to: "/admin/updates",
        link: "Open Server updates",
        admin: true,
      },
    ],
  },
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
      {
        title: "Internal ticket attachments stay internal",
        body: "Files attached to an internal note, or sent with an email from a technician's address, are no longer listed or served in the client portal. A lock marks internal files in a ticket's Attachments card; click it to show a file in the portal. Files attached before this update were sorted once: your own upload stays visible only if your next reply on the ticket, within 10 minutes, was public. Check tickets where a client should still see a file.",
      },
      {
        title: "API keys and authenticator apps ask for your password",
        body: "Creating an API key or setting up an authenticator app asks for your password again (with single sign-on only, create keys within 10 minutes of signing in). Changing your password also revokes your API keys unless you choose to keep them. Your own API keys are listed on My account.",
      },
      {
        title: "Sign-in and single sign-on safeguards",
        body: "Single sign-on no longer moves a technician's link to another identity that shows the same email; unlink it under Technicians first. Emails the identity provider marks as not verified are refused, and the upn and preferred_username claims are used only when \"Match by user name\" is on (on by default for Entra ID). After 20 failed password sign-ins in 10 minutes, an account accepts sign-ins only from addresses it used before. Client portal contacts get at most 10 requested sign-in links a day.",
        admin: true,
      },
      {
        title: "Portal access needs Manage clients",
        body: "Giving a contact client portal access, choosing their portal role, changing the email or billing flag of a portal contact, and sending portal invitations now need the Manage clients permission. Add it to roles that should keep inviting contacts. Changing a contact's email signs them out of the portal and clears their portal password.",
        admin: true,
      },
      {
        title: "Tighter limits for technicians with selected clients",
        body: "Technicians who work with selected clients can read global articles, shared vendors, global folders, general files, and the billing catalog, but can no longer change them. They cannot log time on tickets without a client, those tickets no longer count in their reports, and their purchases must have one of their clients. Ticket attachments need ticket permissions and documentation files documentation permissions. The audit log shows each technician the entries about records their role may view, and only administrators delete clients permanently.",
        admin: true,
      },
      {
        title: "New clients require device approval on new installs",
        body: "A deployment ID is not a secret: with automatic approval, anyone who has it can add a trusted device to a client. Servers installed from 0.1.24 start new clients with Require approval. Servers that already had clients keep Approve automatically for new clients; change it on any client's settings page under Devices. An enrollment that would take over a device whose agent is connected is refused, and new devices per address and deployment ID are limited per hour.",
        admin: true,
      },
      {
        title: "Safer agent traffic",
        body: "Help requests from the tray are limited per device and client, and acknowledgement emails go only to known contacts. The install script must run elevated and keeps its downloads in a folder only SYSTEM and Administrators can use. Monitors that receive SNMP traps directly need a community other than public or private. An agent rollout halts only when devices of at least two clients fail. SYSTEM scripts and Chocolatey get a private TEMP folder, and Chocolatey's settings are closed to users when a source has credentials. Programs installed in a user's own folders no longer show an icon.",
        admin: true,
      },
      {
        title: "Admin access safeguards",
        body: "API keys cannot approve or publish rules, approve keys, or lift stops; a third automatic rule for single devices by the same person needs a second person; only its owner (or someone with admin access security) can launch in a Technician Mode lease. Technician Mode is limited to 6 requests per user an hour, and requests over the device's rate are refused at once. A new alert says when a device's clock is behind the server's, and offline approval stays off until it is right. A damaged admin access journal refuses admin access until a restart, and a program squatting the broker's pipe is named in the admin access error.",
        admin: true,
      },
      {
        title: "Secrets in scripts",
        body: "Ad hoc code, including test runs from the script editor, gets secret custom fields only if you have Reveal secrets; saved scripts, scheduled tasks, and policy scripts get them as before. A secret a script prints is masked in the job output, and the default of a secret script variable is stored encrypted and never shown again. New secret custom fields start with no script access unless you choose it, and new client fields that scripts can set default to read only.",
      },
      {
        title: "Missed update windows wait for the next one",
        body: "A device that was off at its Windows or third-party update install window installs when it comes back only within a day of the window; later than that it waits for the next window, so laptops off over the weekend no longer restart on Monday morning. The Restart pending condition now counts across server restarts, and devices already waiting count from this update.",
        admin: true,
      },
      {
        title: "Billing dates and payments",
        body: "Recurring invoices, automatic billing, and agreements set on the 29th to the 31st now bill on the last day of shorter months and go back to the original day afterward; schedules that already moved keep their day until you set it again. A payment recorded by hand can no longer cover money an online bank payment is already collecting. Invoices with a zero or credit total count as paid once sent. When an invoice created as sent could not be emailed, the activity feed shows an error naming it. If a QuickBooks Desktop answer is lost, IT-Kajigger looks the record up before sending it again.",
        admin: true,
      },
      {
        title: "Forged email no longer joins tickets",
        body: "When your mailbox reports that an incoming email failed its sender checks, IT-Kajigger opens a new ticket marked \"Sender could not be verified\" instead of adding it to the ticket it names, adds no watchers from it, and sends no acknowledgement. Email from an address that belongs to contacts of two clients arrives without a client, for you to file.",
        admin: true,
      },
      {
        title: "Certificates, NetBox, and alert channels",
        body: "Reading a certificate connects only to public addresses unless Settings, Documentation, \"Read certificates from internal network addresses\" is on (installs that already listed plainly internal hosts have it on). If you point NetBox at a different server, enter the API token again. Webhook, Teams, and Slack channels and code signing timestamp services can no longer use loopback or link-local addresses. The API refuses a policy heartbeat below 15 seconds.",
        to: "/admin/settings?tab=documentation",
        link: "Open Documentation settings",
        admin: true,
      },
      {
        title: "Remote sessions end for good",
        body: "When a remote session ends, any connection the device still has that belongs to no live session is closed within about a minute, and a technician session still connected at the 12-hour limit is disconnected. Remote support sessions appear in the session list only for technicians who may give remote support. Support codes are harder to guess, wrong codes typed elsewhere in an office no longer cut off a running support session, and ITKJ Remote Support can no longer register under a managed device's remote ID.",
        admin: true,
      },
      {
        title: "Safer ticket text and sign-in page",
        body: "Ticket and knowledge base text no longer keeps styling, classes, buttons, or media from raw HTML, so an email cannot draw anything over the app; text an HTML email showed as a tag now appears as text. After a session ends, signing in again clears what the previous person's pages had loaded and returns you to the page you were on. Single sign-on errors on the sign-in page are fixed messages.",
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
