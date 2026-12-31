# Configurations

A configuration is a named bundle of Windows settings you define once, like a Group Policy Object: for example
"Harborview clinic PCs" with the two clinic Wi-Fi networks and a centered taskbar without Search. Policies and single
devices apply whole bundles. Devices apply every part of it, put a part back when something changes it, and undo it
when it no longer applies. Each device shows, per configuration and per part, whether it worked and why not.

Configurations live under **Automation › Configurations**. Policies only list them, in their **Configurations**
section, so the settings themselves never clutter the policy editor.

The design is in [plans/configurations.md](plans/configurations.md); the agent side is section 16 of
[agent-protocol.md](agent-protocol.md), and the API is in [api/rmm.md](api/rmm.md) ("Configurations"). Devices need
agent 0.1.44 or later.

## What a configuration holds

A configuration has a section for each kind of setting. A section it does not configure is left alone on devices.

**Find a setting** above the list of sections finds a section by its name, by a setting in it, or by another name for it,
such as `telemetry`, `rdp`, or a service such as `diagtrack`.

| Group | Section | What it sets | How many | For |
|---|---|---|---|---|
| Network | **Wi-Fi networks** | Networks every user of the device can join: name, WPA2-Personal, WPA3-Personal, or open with its own password; or WPA2-Enterprise and WPA3-Enterprise with PEAP, where users (or the device) sign in with their own account, checked against the RADIUS server's names and trusted roots. Connect automatically, hidden network. | Up to 50, each name once | The device |
| Network | **VPN connections** | Connections in Windows' own VPN client for every user: IKEv2, SSTP, L2TP with a pre-shared key, or automatic; split tunneling with routes, a DNS suffix, remembered sign-in. | Up to 50, each name once | The device |
| Network | **Firewall rules** | Windows Firewall rules that allow or block inbound or outbound traffic by protocol, ports, remote addresses, program, and network profile. A rule that would block the device's connection to IT-Kajigger, or DHCP, is refused, and outbound block rules that turn out to cut it, at once or later, are removed again and shown as **Failed** ([more](#outbound-block-rules-and-the-connection-to-it-kajigger)). | Up to 50 sets of up to 100 rules | The device |
| Apps and browsers | **Chrome, Edge, and Brave** | Browser policies: homepage, start pages, new tab page, extensions to install, block, or allow, the password manager, browser sign-in, sync, private windows, developer tools, dangerous site protection, pop-ups, website notifications; in Brave also Rewards, Wallet, VPN, the Leo AI assistant, and Tor windows; and any other policy by its name, for every browser you choose or only some of them. | One | The device |
| Apps and browsers | **Firefox** | Firefox policies: homepage, what opens at start, new tab page, extensions to install, block, or allow, saving passwords, accounts and sync, private windows, telemetry, developer tools, about:config, pop-ups, website notifications, and any other policy by its name. | One | The device |
| Apps and browsers | **OneDrive** | Back up Desktop, Documents, and Pictures to OneDrive without asking users, Files On-Demand, and silent sign-in with the Windows account. | One | The device |
| Apps and browsers | **Office security** | Block macros in files from the internet, what Office does with other macros, Protected View, for Word, Excel, PowerPoint, Access, and Visio; and the Microsoft 365 apps' update channel. | One | Each user, and the device for the update channel |
| User experience | **Taskbar and Start** | Start on the left or centered, Search, Task View, Widgets, the Copilot button, recent files in Start. | One | Each user |
| User experience | **File Explorer** | File name extensions, hidden and system files, full path, compact view, check boxes, recent files and frequent folders in Home, where File Explorer opens, navigation pane items (Home, Gallery, OneDrive, Network, Libraries), desktop icons, and the full right-click menu. | One | Each user |
| User experience | **Wallpaper and lock screen** | A desktop background for each user and a lock screen image for the device, both images from the file library. A new version of the image reaches devices by itself. | One | Each user and the device |
| User experience | **Mapped drives** | Network drives by letter, such as S: for the shared folder, with a label; %USERNAME% gives each user their own folder. Set once or enforced. | Up to 50 sets of up to 20 drives | Each user |
| User experience | **Printers** | Printers from a print server for every user, network printers by address (raw, LPR, or IPP, with Windows' own class drivers), and the default printer. | Up to 50 sets of up to 40 printers | The device |
| Device | **Domain join** | Joins workgroup devices to an Active Directory domain, in the OU you choose, with a join account, and restarts them when you say. Never takes a device out of a domain. | One | The device |
| Device | **Device name** | Names devices by a pattern such as `{client}-{serial:6}`: the client's abbreviation, the type of device (`{type}` is LAPTOP, `{type:3}` is LAP), the serial number, the asset tag, or random characters. | One | The device |
| Device | **Time and time zone** | The time zone or automatic time zone, and the time servers the clock follows (devices in a domain follow the domain unless told otherwise). | One | The device |
| Device | **Power and sleep** | The power plan, display, sleep, and hibernate timeouts plugged in and on battery, what the lid and power button do, and whether the device can hibernate. | One | The device |
| Device | **Background activity** | Microsoft services and scheduled tasks that Windows works without and that are known to keep the disk or processor busy, turned off: compatibility and inventory scans, Windows Error Reporting, the diagnostic data service, usage surveys, the Program Compatibility Assistant, SysMain, search indexing, update sharing, offline maps, media sharing, Xbox and game recording, and widgets ([more](#turning-off-background-activity)). Needs agent 0.1.48. | One | The device |
| Device | **Screen lock and sign-in** | Lock after inactivity, a notice before sign-in, hiding the last user's name, and Ctrl+Alt+Del. | One | The device |
| Device | **Local accounts** | Rename the built-in Administrator (once, never undone), turn it or Guest off. The Administrator stays on where it is the only enabled administrator. | One | The device |
| Device | **Local admin password** | A unique random password for a local administrator on each device (an account of its own or the built-in Administrator), rotated on a schedule, stored here before the device changes to it, and revealed on the device page. | One | The device |
| Device | **Local groups** | Members to add to or remove from local groups such as Administrators and Remote Desktop Users. Members it does not name stay. | Up to 50 sets of up to 20 groups | The device |
| Device | **Password and lockout policy** | Minimum length, age, history, and complexity of local passwords, and when accounts lock and for how long. | One | The device |
| Device | **Remote Desktop** | Allow Remote Desktop connections, require Network Level Authentication, and turn Windows' Remote Desktop firewall rules on or off. | One | The device |
| Security | **BitLocker** | Turns BitLocker on for the Windows drive of every device that is ready for it, without asking anyone. The recovery key is stored here before the drive is protected. | One | The device |
| Security | **Windows Firewall** | Keeps Windows Firewall on for domain, private, and public networks, blocks inbound connections no rule allows, and logs dropped packets. It never turns the firewall off. | One | The device |
| Security | **Certificates** | Public certificates for the device's Trusted Root, Intermediate, and Trusted Publisher stores, pasted or from a .cer file. The form shows each one's subject, expiry, and thumbprint, and asks you to confirm a trusted root. | Up to 50 sets of up to 20 certificates | The device |
| Security | **Security hardening** | SMB1 off, SMB signing, LLMNR and NetBIOS off, WDigest, LSA protection, AutoRun off, Windows Script Host off, PowerShell logging, Remote Assistance off. The form names the risk of each and which need a restart. | One | The device |
| Security | **Restrictions and privacy** | USB storage (read only or blocked), the camera, Microsoft accounts, consumer features, diagnostic data, the advertising ID, activity history, and location. Some are honored only on Enterprise and Education; the form says which. | One | The device |
| Security | **Features and services** | Windows optional features on or off, and how services start and whether they run. Services Windows and IT-Kajigger need are refused. | One | The device |
| Advanced | **Group Policy settings** | Any Group Policy setting by its name, Enabled or Disabled, with the options its template offers, from Microsoft's templates or a software vendor's (below). Settings another section covers are refused with that section's name. | Up to 50 sets of up to 200 settings | The device or each user |
| Advanced | **Registry values** | Values to set or delete, in the device's hive or each user's, for what no other section covers. Places other sections own, and the ones Windows sign-in, the antivirus, the firewall, and IT-Kajigger depend on, are refused. | Up to 50 sets of up to 100 values | The device or each user |
| Advanced | **Check and fix scripts** | A PowerShell check that runs every hour or day on the device by itself, and a fix that runs only when the check fails. Removing it undoes nothing. These scripts get no custom fields; scripts that run as jobs do. | Up to 50 | The device (as SYSTEM) or each signed-in user |

Each section needs an agent that supports it; sections after the first three come with later agent releases, and a
device whose agent does not support a section shows it as **Agent too old**.

Each network, and each of the other sections, is a part of the configuration. Every save makes a new revision of the
whole configuration; **History** lists the revisions and restores an earlier one.

## Turning off background activity

Windows works without each of these, but something else may miss them:

| Turned off | What to expect |
|---|---|
| Compatibility and inventory scans | Windows may offer feature updates late or not at all. |
| Windows Error Reporting | No crash dumps or reports to find out why a program crashes. |
| Diagnostic data service | No data for Intune's Endpoint analytics or Windows Update for Business reports. Onboarding to Defender for Endpoint asks for this service. |
| Usage and device surveys | No device census, which Windows Update for Business reports need. |
| Program Compatibility Assistant | No offer of compatibility settings when an old program or installer fails. |
| SysMain (Superfetch) | Programs may open more slowly the first time, above all from a hard disk. |
| Search indexing | Search in classic Outlook stops working or gets much slower, and so does searching for files. |
| Update sharing | Each device downloads updates for itself. |
| Offline maps | No maps without an internet connection. |
| Media sharing | TVs and other players no longer find the device's media library. |
| Xbox and game recording | Store games and Xbox controllers may not work, and the Game Bar does not record. |
| Widgets | No Widgets in Windows 11 and no news and interests in Windows 10. |

A new section starts with compatibility scans and error reporting turned off, and leaves the rest alone.

**No** keeps something on for some devices: put it in a configuration higher in the order, and the one below no longer
turns it off there. **Leave alone** decides nothing.

Windows updates can turn these back on. The agent checks every hour and turns them off again. Removing the section puts
everything back and starts the services that were running before.

Windows Update, Delivery Optimization, and Defender are not on the list: devices need them to stay patched and protected.
Any other service can be turned off by name under **Features and services**.

## Outbound block rules and the connection to IT-Kajigger

A rule that cuts a device off could not be taken back from here, so the device does it.

- **Rules that block DHCP are refused** when you save them. The device would keep working until its network address runs
  out, hours or days later, and then lose every connection. Use TCP, or UDP with the remote ports you mean; to block all
  UDP but DNS and DHCP, use the ports 1-52, 54-66, 68-546, and 548-65535. A configuration saved earlier with such a rule
  shows the rule as **Failed**, and devices delete it.
- **After adding such rules,** the device checks that it can still connect. If not, it removes them.
- **Later,** when it has had no connection for 30 minutes, it tests whether its own rules are the reason. For that it turns
  some of them **off for about a minute**, or a few minutes when one of them is the reason. Rules that are not the reason go
  back on.

Know this before you use an outbound block rule to keep data on a device:

- Only rules that could cut the connection are ever turned off: rules for any protocol, for the port IT-Kajigger uses (usually
  TCP 443), and for looking up names (DNS), as long as they are not for one other program. A rule for file shares,
  mail, or a single program stays on.
- Rules without a protocol count as well, also when they name addresses. To keep such a rule out of the test, give it the
  protocol and ports it is about.
- The first test comes after 30 minutes without a connection, then after 1, 2, 4, 8, and 16 more hours, then once a day.
  Reconnecting in between does not bring the next one closer; only whole days with a connection shorten these waits again.
- The device's activity shows each test: when, for how long, which configurations, and what came of it.

## Group Policy settings

A Group Policy setting works here without a domain: pick it by name, choose Enabled or Disabled, and fill in its
options. The section shows the setting's own explanation and the registry values it sets.

The settings come from administrative templates, the .admx and .adml files Group Policy itself uses. IT-Kajigger ships
none, so an administrator imports them once under **Administration > Policy templates**:

- Every Windows PC has Microsoft's templates in `C:\Windows\PolicyDefinitions`. Compress that folder to a .zip file on a
  PC with your newest version of Windows and upload it. Only the English texts are kept when the folder has them.
- Software vendors offer templates for their own products. Upload the .zip file, or the .admx file with its .adml file.

What to know:

- **Newer templates.** Importing a file again replaces the older one. Devices keep the values they have until someone
  saves the configuration again.
- **Removing a template** changes nothing on devices. Its settings stay in the configurations that use them, with their
  values, but cannot be changed until the template is imported again.
- **A domain's Group Policy wins** where it sets the same value; the device then shows the setting as **Contested**.
- **Lists.** Group Policy empties a list before it writes the entries, unless the template says to add to it. A
  configuration only adds its entries: entries that were there before stay.
- **Settings the registry alone does not switch on.** Windows applies a few settings, such as disk quotas, through a
  component of Group Policy. The section says so on each of them; try those on one device first.
- **Not offered**: settings whose place Windows sign-in, the antivirus, the firewall, or IT-Kajigger depends on. The
  search shows them with the reason.

## Starting points

**New configuration** offers four ready-made sets of settings to start from, or nothing:

| Starting point | For | What it holds |
|---|---|---|
| Workstation security | Workstations | BitLocker, Windows Firewall, security hardening, screen lock, password and lockout rules, Guest off |
| Server security | Servers | Windows Firewall, security hardening with SMB signing, Remote Desktop with Network Level Authentication, password and lockout rules, Guest off |
| Browser and Office security | Workstations | Dangerous sites and downloads blocked and no website notifications in Chrome and Edge, and no macros in files from the internet |
| Clean desktop | Workstations | A quieter taskbar and File Explorer, file name extensions shown, and Windows' own ads and suggestions off |

The form names what may stop working with each one, such as scanning to a folder from old copiers. You get a copy to
review and change; a later version of IT-Kajigger that changes a starting point changes nothing you saved.

**Duplicate**, in a configuration's menu, copies it with its stored passwords, for example to change it for one client.

## Applying one

1. Create it with **New configuration**, then choose **Add to policy**. Every device that policy applies to gets it
   within a minute or two of its next policy refresh.
2. To try it first, use **Try on one device** on the configuration, or **Add configuration** on a device's
   **Configurations** tab: that device applies it through its own overrides, whatever its policies say.
3. Limit it to chosen clients under **Available to**, and to workstations, servers, or both under **Devices**. A policy
   that lists it applies it only to devices that match both.

A policy that inherits a configuration can switch it off for its own devices, and a device's **Configurations** tab
has **Not on this device** for one machine.

## Trying a change on some devices first

When you save changed settings, or create a configuration, choose **Some devices first** under **Who gets it first**.
The pilot is a share of the configuration's devices (5 to 50 percent), the devices in a device group now, or both. The
others keep the settings they have, or nothing yet for a new configuration.

The configuration's page shows how the pilot devices are doing. **Release to every device** ends the pilot, and **Undo
the pilot** gives its devices back what the others have. The pilot can also be released by itself after 1, 3, or 7
days: it waits when a pilot device failed, or when none has applied the change yet, and the page says so. Changing the
settings again during a pilot goes to the pilot devices, and the wait starts over.

## Only reporting

Under **Where it applies**, **Only report differences** makes a configuration change nothing. Devices compare
themselves with it and show **As set** or **Differs**, with what would change. Use it to see what a security baseline
would do to servers before you apply it, or to check devices something else manages. It takes no setting away from
other configurations and opens no alerts.

Switching a configuration from applying to reporting makes devices undo what it set first. Two sections always show
**Differs**: **Firewall rules**, since only this configuration can create its own rules, and a **Device name** pattern
with random characters.

## Compliance

**RMM › Compliance** answers which devices meet your security requirements, from what their agents already report:

| Requirement | A device meets it when |
|---|---|
| Drive encryption | BitLocker protects the Windows drive. Laptops, tablets, and desktops only, unless you change that. |
| Firewall | Windows Firewall is on for every kind of network, or another firewall is. |
| Antivirus | An antivirus is on, by a current report from the device, and Microsoft Defender's definitions are at most 7 days old. A device that is switched off keeps its last answer ([more](#when-the-antivirus-is-not-known)). |
| Updates | No critical or important update has been missing for more than 14 days, and it searched for updates in the last 30 days ([more](#how-updates-count)). |
| Windows version | Microsoft still sends updates for its version of Windows. |
| Configurations | Every configuration its policies give it is applied, and none differs ([more](#how-configurations-count)). |

A device that has not reported enough, or was offline for more than 30 days, is **Not known**. Administrators choose
which requirements count, and the numbers, under **Requirements**.

### How updates count

Compliance uses the same rule as the Patching page and **Reports › Device health**:

- An update that Microsoft gave no rating counts as important when it is a security update, and as critical when it is a
  critical update. Most monthly updates come without a rating.
- **Blocked updates do not count.** The check and the report say how many there are.
- The days start when the device first reported the update. When a new monthly update replaces one that was never
  installed, the days go on, also across an optional preview in between: a device that installs none fails after 14 days
  and stays that way.
- A device whose last complete search for updates is more than 30 days old is **Not known**, unless an update it is
  known to lack is late already.

### How configurations count

The check looks at every configuration the device should have, also one it has not reported yet:

- One that failed, or that differs from a report-only configuration, makes the device **Not compliant**,
  also when the failure is only [acknowledged](#acknowledging-a-failure). A failure that is excused as well does not count.
  An acknowledged BitLocker failure is left out either way, because **Drive encryption** already reports that drive.
- One that is not applied yet makes it **Not known**: the device has not reported the current revision, waits for a restart,
  a download, or the network, or its agent is too old for a section. The check names these configurations.
- A section that waits only for people to sign in counts as applied. The device applies it when they do.
- A section that does not concern the device, or that a stronger configuration overrides, does not count.

### When the antivirus is not known

Devices report their antivirus with every inventory, once an hour by default. A report counts for two of these intervals
and two hours more: four hours by default. When a device that is online sends none for longer, nobody knows whether the
antivirus is still on, so the device is **Not known**, never compliant, whatever its last report said.

A device that is switched off keeps the answer from when it was last online, with the date: "Protected when last online,
Dec 22, 6:10 PM", or what was wrong then.

- The report must still have counted when the device was switched off. When it became overdue while the device was online,
  the device stays Not known. Only when the server itself is restarted before the device's next heartbeat, the answer
  from that last heartbeat stays.
- The answer stays for up to 30 days. When **Requirements** give a device less time offline, compliance stops counting it
  sooner.
- When the device is back, the answer and its date stay until its first report is due: after two hours of connected time.
  A computer that wakes for a minute at night and sleeps again keeps its answer. These minutes add up, so two hours in all
  without a report make the device Not known, until it reports.

The **Antivirus** page, the device's **Antivirus** tab, and the compliance report say the same.

| What the check says | What to do |
|---|---|
| Not known yet | Nothing: a device that has just enrolled, or whose antivirus does not answer yet, sends its first report within two hours of connecting. |
| No current report, device offline | Nothing: the device reports when it is online again. It was online for two hours or more without one, or last sent one more than 30 days ago. |
| No current report, device online | Look at the agent's log on the device. |
| This version of the agent does not report it | Update the agent. Agents up to 0.1.43 do not report while Microsoft Defender is off, as it is beside another product. |
| A product is installed, but Windows Server does not say whether it is on | Check it on the server, then excuse the device from the check. |
| No antivirus that Windows knows of | Check on the device which one it has. If one is on, excuse the device. |

An antivirus that the device reports as off, not running, or not answering is **Not compliant**. Microsoft Defender says
that it is not running for a moment while it updates itself, so the agent looks again after 5 minutes before it reports
that.

### Excusing a device

A device's Overview has the same checks with what to do about each one. When a device cannot meet one, **Excuse** it with
a reason; it then counts as compliant without it. **Reports › Security compliance** lists the result per device, client,
or requirement, with every exception and its reason, to print or export for an audit or a cyber insurance form.

- An excuse never ends unless you give it a last day, which must be after today. Updates of IT-Kajigger or of the agent do
  not end it.
- After its last day the device is **Not compliant** again. The device and the Compliance page then show when the excuse
  ended and its reason, and **Excuse again** renews it.
- Excusing a device from **Configurations** covers every configuration, also one that fails later. To accept a single
  failure, such as one setting that Windows refuses to change, [excuse that failure](#acknowledging-a-failure) instead.

## When two configurations set the same thing

Two parts of one configuration never set the same thing: a configuration cannot hold two networks of the same name.

Two configurations never fight over the same setting (the same Wi-Fi network, the same browser policy, the same
taskbar value). The stronger one wins: a device's own overrides, then its deepest folder up to the global level, then
the order of policies on a folder. Inside one policy, its own configurations beat the ones it inherits from its parent,
and otherwise the first in the list wins. The weaker configuration still applies everything else it sets. A part that
loses every setting shows **Overridden**, and the device page names the configuration that won.

## Keeping it applied

Devices check every configuration every hour. A Wi-Fi network someone deleted or a browser policy someone changed is
put back, and the device counts the correction. When the same setting is changed back three times in a day, something
else manages it (usually domain Group Policy), and the device shows it as **Contested**.

Taskbar values are set per user, either **Set once** (the user may change it afterward) or **Enforce** (put back at
every check). Users who are signed in get them at once; other users at their next sign-in; new users start with the
values set once. Some take effect only after the user signs out and back in.

## Removing one

When a configuration leaves a device (removed from the policy, switched off, or no longer available to the client),
the device undoes what it did: values go back to what they were before, as long as nobody changed them since, and Wi-Fi
networks, VPN connections, printers, firewall rules, drives, and certificates it added are removed. Removing one part
from a configuration, such as one network, undoes only that part. Some things stay:

- a time zone it set, a new name for the Administrator, and what check-and-fix scripts did;
- a domain join and a device name: devices stay in the domain and keep their names;
- BitLocker: drives stay encrypted, and their recovery keys stay stored here;
- a local admin password: the account stays, with its last password kept here, and is no longer rotated;
- members a Local groups part removed are not added back, so nobody regains administrator rights unnoticed;
- folders OneDrive already backed up stay in OneDrive, and the default printer stays.

**Uninstalling the agent leaves configurations in place.** Everything they set stays on the computer, including firewall
rules and the local admin account. To undo them, take them off the device first and wait until its **Configurations** tab
no longer lists them.

An agent that is installed again and recognized as the same device goes on with them: it keeps them applied, rotates the
password, and can still undo them. The one exception is an earlier value that may have been a secret, such as a stored
password: undoing deletes the setting instead of putting that value back.

The new agent does not know what the one before it changed if that one was uninstalled from IT-Kajigger or with
`--forget`, or if the computer becomes another device. A local admin account it finds there then counts as someone else's,
and the part fails unless **Manage an existing account of this name** is on.

When you **accept** a computer as an existing device, the results of the computer before are cleared, and each part counts
as not reported until the accepted one reports. The stored local admin password is that of the computer before until the accepted
one rotates it.

## What each device shows

Each part has a state of its own, and a configuration shows the state of its worst part: one failed network makes the
configuration **Failed** on that device, and its row opens to show which part failed and why. A part that does not
apply (a network on a desktop without Wi-Fi) does not hide the parts that did.

| State | Meaning |
|---|---|
| Applied | In place. A warning may come with it, such as a browser policy Chrome, Edge, and Brave ignore on this device. |
| Pending | The device has not reported the current revision yet, often because it is offline. |
| Waits for sign-in | Applied for the users signed in; the others get it when they sign in. |
| Waits for the server | The device needs a password (Wi-Fi, domain join, VPN) and asks for it when it is connected. |
| Downloading | An image from the file library is on its way to the device. |
| Waits for the network | It needs something that is not there now: a domain controller for the domain, or a VPN connection that is in use and changes once it disconnects. |
| Waits for a restart | Windows applies the change at the next restart. IT-Kajigger restarts a device only for a domain join or a new name, and only when that part says so (when nobody is signed in, or at a set time with a 15-minute notice). |
| In progress | BitLocker is being turned on, or Windows is encrypting the drive. |
| Differs | The configuration only reports, and the device has something else than it sets. Nothing was changed. |
| Failed | The device tried and could not apply it; the reason is shown. **Retry** asks it to try every part again now. To have a device apply its whole policy again, choose **Refresh policy** in its menu, or **Refresh online devices** under **Devices using this policy** in the policy. |
| Acknowledged | It fails for a reason a technician acknowledged ([more](#acknowledging-a-failure)). |
| Not applicable | It cannot apply here, such as a Wi-Fi network on a desktop without a Wi-Fi adapter, or a setting this Windows edition ignores. |
| Overridden | A stronger configuration sets everything this one sets. |
| Removing | The device is undoing it. |

A configuration that has failed on a device for an hour opens an alert on that device, which closes by itself once
nothing fails there. Failing configurations also show at the top of the device's Overview and of the Configurations
list.

### Acknowledging a failure

Some failures stay until the hardware is replaced, such as BitLocker on a computer without a TPM. **Acknowledge** next to
the failure, with a note if you like, takes it out of the failed counts, the device's health issues, and the alert. It also
no longer holds back a pilot. To acknowledge the same on several devices, select them on the configuration's **Devices** tab.

- A new revision of the configuration does not bring it back. Another reason does, and so does another setting of the same
  section that fails.
- Once the section has applied, the acknowledgment is gone: if it fails later, it shows as **Failed**.
- **Show as failed again** takes the acknowledgment back.

The device stays **Not compliant** while the failure is only acknowledged. When that failure does not matter for your
security requirements, choose **Yes** under **Excuse from compliance** and say why, or **Excuse from compliance** next to
a failure acknowledged earlier. It then no longer counts, and the compliance report lists it with the reason. The excuse
covers only what fails now: another reason, or another setting, makes the device **Not compliant** again, and the excuse
ends once the section has applied. It needs the permission **Manage devices**.

## Passwords

Wi-Fi passwords, the domain join password, and VPN pre-shared keys are stored encrypted on the server and are never
shown again after you save them, to anyone; type a new one to replace it. Making a network open (or enterprise) deletes
its password. None is part of a device's policy: the device asks the server for it over its connection when it needs it.
A Wi-Fi password and a pre-shared key are then stored by Windows; the join password is used for one attempt and
forgotten.

**When the domain refuses the join password.** A wrong or expired join password is tried on one device only: the
server then gives it to no other device, so the account is not locked out across the fleet. The configuration says
which device the domain refused it on. Fix the cause (the password, the user name, or a locked or disabled account),
then save the password again: saving it, even unchanged, or changing the domain or user name lets every device try
again. A join that fails for another reason is tried again after an hour, doubling up to a day.

**Local admin passwords** go the other way: each device makes its own and stores it on the server before it changes
the account to it, so the stored password always works. A device's **Details** tab shows the account, when it was last
rotated and is next due, **Reveal** (for technicians who may reveal credentials; it hides after a minute, and every
view is recorded in the audit log and the device's activity), and **Rotate now**. When a device could not confirm a
change, for example after a power cut, both passwords are shown until the next rotation settles it. Replaced passwords
are kept for 30 days, for a device restored from an older image.

## Things to know

- **BitLocker** needs Windows Pro, Enterprise, or Education, a TPM that is ready, and **Store BitLocker recovery keys** on
  in the device's policy. A device that is not ready shows what is missing. After a failure the server tries again
  after 1, 4, and then every 24 hours. Protection that someone or an update suspended is turned back on once the device has
  restarted and a day has passed. A drive that is encrypted already keeps its encryption method.
- **Windows Firewall.** Blocking unexpected inbound connections is how Windows is set up at first, but a server where
  someone turned the firewall off may run services without a rule. Try it there with **Only report differences** or a
  pilot, and add the missing rules under **Firewall rules**. Where a domain's Group Policy turns the firewall off, the
  device shows **Failed** and says so. A device protected by another firewall is left alone.
- **Chrome, Edge, and Brave on devices outside a domain.** These browsers ignore some policies (the homepage, the pages
  that open at start, the new tab page, and extensions from outside their stores) on Windows devices that are neither
  joined to a domain nor managed. The form marks those settings, and such devices show a warning.
- **Firefox** reads its policies when it starts, so a change reaches users the next time they open it. It takes them on
  every device, joined to a domain or not. `about:policies` in Firefox lists what it took and what it could not read.
- **WPA3.** Only devices whose Wi-Fi adapter supports WPA3 can join a WPA3-Personal network. For a network in WPA2/WPA3
  mixed mode, choose WPA2-Personal.
- **Windows changes its taskbar.** Some Windows builds refuse the Widgets change or have no Copilot button; the device
  reports that value as failed or not applicable, and the rest still apply.
- **Restoring a revision.** Parts keep their stored passwords. A part that was removed since comes back without one, so
  restoring a revision with a secured network, a domain join, or an L2TP VPN that no longer exists is refused: add it
  again with its password instead.
- **Trusted root certificates.** Every device a configuration reaches trusts whatever a root in it signs, including
  certificates for any web site, so whoever holds the root's private key can read those devices' encrypted traffic.
  The form asks you to confirm each new or changed root, and a certificate moved into Trusted root from another store.
  Private keys and PFX files are refused.
- **Enterprise Wi-Fi** needs the RADIUS server's root on the devices: add it under **Certificates** in the same
  configuration, or mark it as already there. Users are never asked whether to trust an unknown server, so a fake
  access point cannot collect their passwords. Certificate sign-in (EAP-TLS) is not offered yet.
- **Domain join.** Use a join account that may only create computer accounts in the OU, and keep the configuration to
  the devices you mean: any workgroup device it reaches is joined. Devices joined to another domain or to Entra ID,
  domain controllers, and Windows Home are left alone. A domain-joined device is renamed only when the same
  configuration also joins that domain, since renaming it needs the join account.
- **Permissions.** Creating, changing, and adding configurations to policies needs **Edit automation** with access to
  all clients, the same as editing policies. Importing and removing policy templates needs an administrator. **Retry** needs **Edit automation** or **Manage devices**, for devices of
  the clients a technician can see. Viewing them needs **View devices**.
