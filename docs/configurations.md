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
| Network | **Wi-Fi networks** | Networks every user of the device can join: name, WPA2-Personal, WPA3-Personal, or open, its own password, connect automatically, hidden network. | Up to 50, each name once | The device |
| Apps and browsers | **Chrome and Edge** | Browser policies: homepage, start pages, new tab page, extensions to install, block, or allow, the password manager, browser sign-in, sync, private windows, developer tools, dangerous site protection, pop-ups, and any other policy by its name, for both browsers or only one. | One | The device |
| User experience | **Taskbar and Start** | Start on the left or centered, Search, Task View, Widgets, the Copilot button, recent files in Start. | One | Each user |
| User experience | **File Explorer** | File name extensions, hidden and system files, full path, compact view, check boxes, recent files and frequent folders in Home, where File Explorer opens, navigation pane items (Home, Gallery, OneDrive, Network, Libraries), desktop icons, and the full right-click menu. | One | Each user |
| User experience | **Wallpaper and lock screen** | A desktop background for each user and a lock screen image for the device, both images from the file library. A new version of the image reaches devices by itself. | One | Each user and the device |
| Device | **Time and time zone** | The time zone or automatic time zone, and the time servers the clock follows (devices in a domain follow the domain unless told otherwise). | One | The device |
| Device | **Power and sleep** | The power plan, display, sleep, and hibernate timeouts plugged in and on battery, what the lid and power button do, and whether the device can hibernate. | One | The device |
| Device | **Screen lock and sign-in** | Lock after inactivity, a notice before sign-in, hiding the last user's name, and Ctrl+Alt+Del. | One | The device |
| Device | **Local accounts** | Rename the built-in Administrator (once, never undone), turn it or Guest off. The Administrator stays on where it is the only enabled administrator. | One | The device |
| Device | **Password and lockout policy** | Minimum length, age, history, and complexity of local passwords, and when accounts lock and for how long. | One | The device |
| Security | **Security hardening** | SMB1 off, SMB signing, LLMNR and NetBIOS off, WDigest, LSA protection, AutoRun off, Windows Script Host off, PowerShell logging, Remote Assistance off. The form names the risk of each and which need a restart. | One | The device |
| Security | **Restrictions and privacy** | USB storage (read only or blocked), the camera, Microsoft accounts, consumer features, diagnostic data, the advertising ID, activity history, and location. Some are honored only on Enterprise and Education; the form says which. | One | The device |
| Security | **Features and services** | Windows optional features on or off, and how services start and whether they run. Services Windows and IT-Kajigger need are refused. | One | The device |
| Advanced | **Registry values** | Values to set or delete, in the device's hive or each user's, for what no other section covers. Places other sections own, and the ones Windows sign-in, the antivirus, the firewall, and IT-Kajigger depend on, are refused. | Up to 50 sets of up to 100 values | The device or each user |
| Advanced | **Check and fix scripts** | A PowerShell check that runs every hour or day on the device by itself, and a fix that runs only when the check fails. Removing it undoes nothing. | Up to 50 | The device (as SYSTEM) or each signed-in user |

Each section needs an agent that supports it; sections after the first three come with a later agent release.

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
networks it added are removed. Removing one part from a configuration, such as one network, undoes only that part. A time zone it set, a new name for the Administrator, and what check-and-fix scripts did stay.

## What each device shows

Each part has a state of its own, and a configuration shows the state of its worst part: one failed network makes the
configuration **Failed** on that device, and its row opens to show which part failed and why. A part that does not
apply (a network on a desktop without Wi-Fi) does not hide the parts that did.

| State | Meaning |
|---|---|
| Applied | In place. A warning may come with it, such as a browser policy Chrome and Edge ignore on this device. |
| Pending | The device has not reported the current revision yet, often because it is offline. |
| Waits for sign-in | Applied for the users signed in; the others get it when they sign in. |
| Waits for the server | The device needs the Wi-Fi password and asks for it when it is connected. |
| Downloading | An image from the file library is on its way to the device. |
| Waits for a restart | Windows applies the change at the next restart. IT-Kajigger never restarts a device for a configuration. |
| Failed | The device tried and could not apply it; the reason is shown. **Retry** asks it to try every part again now. |
| Not applicable | It cannot apply here, such as a Wi-Fi network on a desktop without a Wi-Fi adapter, or a setting this Windows edition ignores. |
| Overridden | A stronger configuration sets everything this one sets. |
| Removing | The device is undoing it. |

A configuration that has failed on a device for an hour opens an alert on that device, which closes by itself once
nothing fails there. Failing configurations also show at the top of the device's Overview and of the Configurations
list.

## Passwords

Each Wi-Fi network has its own password. It is stored encrypted on the server and is never shown again after you save
it, to anyone; type a new one to replace it. Making a network open deletes its password. It is never part of a device's policy: the device asks the server for it over its connection when it
needs it and keeps no copy. Windows then stores it with the network, where administrators of that device can read it
and standard users cannot.

## Things to know

- **Chrome and Edge on devices outside a domain.** Both browsers ignore some policies (the homepage, the pages that open
  at start, the new tab page, and extensions from outside their stores) on Windows devices that are neither joined to
  a domain nor managed. The form marks those settings, and such devices show a warning.
- **WPA3.** Only devices whose Wi-Fi adapter supports WPA3 can join a WPA3-Personal network. For a network in WPA2/WPA3
  mixed mode, choose WPA2-Personal.
- **Windows changes its taskbar.** Some Windows builds refuse the Widgets change or have no Copilot button; the device
  reports that value as failed or not applicable, and the rest still apply.
- **Restoring a revision.** Networks keep their stored passwords. A network that was removed since comes back without
  one, so restoring a revision with a secured network that no longer exists is refused: add the network again with its
  password instead.
- **Permissions.** Creating, changing, and adding configurations to policies needs **Edit automation** with access to
  all clients, the same as editing policies. **Retry** needs **Edit automation** or **Manage devices**, for devices of
  the clients a technician can see. Viewing them needs **View devices**.
