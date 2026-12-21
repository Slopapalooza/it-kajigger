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

| Group | Section | What it sets | How many | For |
|---|---|---|---|---|
| Network | **Wi-Fi networks** | Networks every user of the device can join: name, WPA2-Personal, WPA3-Personal, or open with its own password; or WPA2-Enterprise and WPA3-Enterprise with PEAP, where users (or the device) sign in with their own account, checked against the RADIUS server's names and trusted roots. Connect automatically, hidden network. | Up to 50, each name once | The device |
| Network | **VPN connections** | Connections in Windows' own VPN client for every user: IKEv2, SSTP, L2TP with a pre-shared key, or automatic; split tunneling with routes, a DNS suffix, remembered sign-in. | Up to 50, each name once | The device |
| Network | **Firewall rules** | Windows Firewall rules that allow or block inbound or outbound traffic by protocol, ports, remote addresses, program, and network profile. A rule that would block the device's connection to IT-Kajigger is refused. | Up to 50 sets of up to 100 rules | The device |
| Apps and browsers | **Chrome and Edge** | Browser policies: homepage, start pages, new tab page, extensions to install, block, or allow, the password manager, browser sign-in, sync, private windows, developer tools, dangerous site protection, pop-ups, and any other policy by its name, for both browsers or only one. | One | The device |
| Apps and browsers | **OneDrive** | Back up Desktop, Documents, and Pictures to OneDrive without asking users, Files On-Demand, and silent sign-in with the Windows account. | One | The device |
| Apps and browsers | **Office security** | Block macros in files from the internet, what Office does with other macros, Protected View, for Word, Excel, PowerPoint, Access, and Visio; and the Microsoft 365 apps' update channel. | One | Each user, and the device for the update channel |
| User experience | **Taskbar and Start** | Start on the left or centered, Search, Task View, Widgets, the Copilot button, recent files in Start. | One | Each user |
| User experience | **File Explorer** | File name extensions, hidden and system files, full path, compact view, check boxes, recent files and frequent folders in Home, where File Explorer opens, navigation pane items (Home, Gallery, OneDrive, Network, Libraries), desktop icons, and the full right-click menu. | One | Each user |
| User experience | **Wallpaper and lock screen** | A desktop background for each user and a lock screen image for the device, both images from the file library. A new version of the image reaches devices by itself. | One | Each user and the device |
| User experience | **Mapped drives** | Network drives by letter, such as S: for the shared folder, with a label; %USERNAME% gives each user their own folder. Set once or enforced. | Up to 50 sets of up to 20 drives | Each user |
| User experience | **Printers** | Printers from a print server for every user, network printers by address (raw, LPR, or IPP, with Windows' own class drivers), and the default printer. | Up to 50 sets of up to 40 printers | The device |
| Device | **Domain join** | Joins workgroup devices to an Active Directory domain, in the OU you choose, with a join account, and restarts them when you say. Never takes a device out of a domain. | One | The device |
| Device | **Device name** | Names devices by a pattern such as `{client}-{serial:6}`: the client's abbreviation, the serial number, the asset tag, or random characters. | One | The device |
| Device | **Time and time zone** | The time zone or automatic time zone, and the time servers the clock follows (devices in a domain follow the domain unless told otherwise). | One | The device |
| Device | **Power and sleep** | The power plan, display, sleep, and hibernate timeouts plugged in and on battery, what the lid and power button do, and whether the device can hibernate. | One | The device |
| Device | **Screen lock and sign-in** | Lock after inactivity, a notice before sign-in, hiding the last user's name, and Ctrl+Alt+Del. | One | The device |
| Device | **Local accounts** | Rename the built-in Administrator (once, never undone), turn it or Guest off. The Administrator stays on where it is the only enabled administrator. | One | The device |
| Device | **Local admin password** | A unique random password for a local administrator on each device (an account of its own or the built-in Administrator), rotated on a schedule, stored here before the device changes to it, and revealed on the device page. | One | The device |
| Device | **Local groups** | Members to add to or remove from local groups such as Administrators and Remote Desktop Users. Members it does not name stay. | Up to 50 sets of up to 20 groups | The device |
| Device | **Password and lockout policy** | Minimum length, age, history, and complexity of local passwords, and when accounts lock and for how long. | One | The device |
| Device | **Remote Desktop** | Allow Remote Desktop connections, require Network Level Authentication, and turn Windows' Remote Desktop firewall rules on or off. | One | The device |
| Security | **Certificates** | Public certificates for the device's Trusted Root, Intermediate, and Trusted Publisher stores, pasted or from a .cer file. The form shows each one's subject, expiry, and thumbprint, and asks you to confirm a trusted root. | Up to 50 sets of up to 20 certificates | The device |
| Security | **Security hardening** | SMB1 off, SMB signing, LLMNR and NetBIOS off, WDigest, LSA protection, AutoRun off, Windows Script Host off, PowerShell logging, Remote Assistance off. The form names the risk of each and which need a restart. | One | The device |
| Security | **Restrictions and privacy** | USB storage (read only or blocked), the camera, Microsoft accounts, consumer features, diagnostic data, the advertising ID, activity history, and location. Some are honored only on Enterprise and Education; the form says which. | One | The device |
| Security | **Features and services** | Windows optional features on or off, and how services start and whether they run. Services Windows and IT-Kajigger need are refused. | One | The device |
| Advanced | **Registry values** | Values to set or delete, in the device's hive or each user's, for what no other section covers. Places other sections own, and the ones Windows sign-in, the antivirus, the firewall, and IT-Kajigger depend on, are refused. | Up to 50 sets of up to 100 values | The device or each user |
| Advanced | **Check and fix scripts** | A PowerShell check that runs every hour or day on the device by itself, and a fix that runs only when the check fails. Removing it undoes nothing. | Up to 50 | The device (as SYSTEM) or each signed-in user |

Each section needs an agent that supports it; sections after the first three come with later agent releases, and a
device whose agent does not support a section shows it as **Agent too old**.

Each network, and each of the other sections, is a part of the configuration. Every save makes a new revision of the
whole configuration; **History** lists the revisions and restores an earlier one.

## Applying one

1. Create it with **New configuration**, then choose **Add to policy**. Every device that policy applies to gets it
   within a minute or two of its next policy refresh.
2. To try it first, use **Try on one device** on the configuration, or **Add configuration** on a device's
   **Configurations** tab: that device applies it through its own overrides, whatever its policies say.
3. Limit it to chosen clients under **Available to**, and to workstations, servers, or both under **Devices**. A policy
   that lists it applies it only to devices that match both.

A policy that inherits a configuration can switch it off for its own devices, and a device's **Configurations** tab
has **Not on this device** for one machine.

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
- a local admin password: the account stays, with its last password kept here, and is no longer rotated;
- members a Local groups part removed are not added back, so nobody regains administrator rights unnoticed;
- folders OneDrive already backed up stay in OneDrive, and the default printer stays.

## What each device shows

Each part has a state of its own, and a configuration shows the state of its worst part: one failed network makes the
configuration **Failed** on that device, and its row opens to show which part failed and why. A part that does not
apply (a network on a desktop without Wi-Fi) does not hide the parts that did.

| State | Meaning |
|---|---|
| Applied | In place. A warning may come with it, such as a browser policy Chrome and Edge ignore on this device. |
| Pending | The device has not reported the current revision yet, often because it is offline. |
| Waits for sign-in | Applied for the users signed in; the others get it when they sign in. |
| Waits for the server | The device needs a password (Wi-Fi, domain join, VPN) and asks for it when it is connected. |
| Downloading | An image from the file library is on its way to the device. |
| Waits for the network | It needs something that is not there now: a domain controller for the domain, or a VPN connection that is in use and changes once it disconnects. |
| Waits for a restart | Windows applies the change at the next restart. IT-Kajigger restarts a device only for a domain join or a new name, and only when that part says so (when nobody is signed in, or at a set time with a 15-minute notice). |
| Failed | The device tried and could not apply it; the reason is shown. **Retry** asks it to try every part again now. |
| Not applicable | It cannot apply here, such as a Wi-Fi network on a desktop without a Wi-Fi adapter, or a setting this Windows edition ignores. |
| Overridden | A stronger configuration sets everything this one sets. |
| Removing | The device is undoing it. |

A configuration that has failed on a device for an hour opens an alert on that device, which closes by itself once
nothing fails there. Failing configurations also show at the top of the device's Overview and of the Configurations
list.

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
again. A failed join also waits an hour before the same device tries again, doubling up to a day.

**Local admin passwords** go the other way: each device makes its own and stores it on the server before it changes
the account to it, so the stored password always works. A device's **Details** tab shows the account, when it was last
rotated and is next due, **Reveal** (for technicians who may reveal credentials; it hides after a minute, and every
view is recorded in the audit log and the device's activity), and **Rotate now**. When a device could not confirm a
change, for example after a power cut, both passwords are shown until the next rotation settles it. Replaced passwords
are kept for 30 days, for a device restored from an older image.

## Things to know

- **Chrome and Edge on devices outside a domain.** Both browsers ignore some policies (the homepage, the pages that open
  at start, the new tab page, and extensions from outside their stores) on Windows devices that are neither joined to
  a domain nor managed. The form marks those settings, and such devices show a warning.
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
  all clients, the same as editing policies. **Retry** needs **Edit automation** or **Manage devices**, for devices of
  the clients a technician can see. Viewing them needs **View devices**.
