# Configurations

A configuration is a Windows setting you define once and policies apply: an office Wi-Fi network, the homepage and
extensions of Chrome and Edge, or Start on the left with Search hidden. Devices apply it, put it back when something
changes it, and undo it when it no longer applies. Each device shows, per configuration, whether it worked and why
not.

Configurations live under **Automation › Configurations**. Policies only list them, in their **Configurations**
section, so the settings themselves never clutter the policy editor.

The design is in [plans/configurations.md](plans/configurations.md); the agent side is section 16 of
[agent-protocol.md](agent-protocol.md), and the API is in [api/rmm.md](api/rmm.md) ("Configurations"). Devices need
agent 0.1.44 or later.

## Types

| Type | What it sets | For |
|---|---|---|
| **Wi-Fi network** | A network every user of the device can join: name, WPA2-Personal, WPA3-Personal, or open, the password, connect automatically, hidden network. | The device |
| **Browser settings** | Chrome and Edge policies: homepage, pages that open at start, new tab page, extensions to install, block, or allow, the password manager, browser sign-in, sync, private windows, developer tools, dangerous site protection, pop-ups, and any other policy by its name, for both browsers or only one. Where the two browsers name a setting differently, each gets its own name. | The device |
| **Taskbar and Start** | Start on the left or centered, Search, the Task View button, Widgets, the Copilot button, and recent files in Start. | Each user |

## Applying one

1. Create it with **New configuration**, then choose **Add to policy**. Every device that policy applies to gets it
   within a minute or two of its next policy refresh.
2. To try it first, use **Try on one device**: that device applies it through its own overrides, whatever its policies
   say.
3. Limit it to chosen clients under **Available to**, and to workstations, servers, or both under **Devices**. A policy
   that lists it applies it only to devices that match both.

A policy that inherits a configuration can switch it off for its own devices, and a device's **Configurations** tab
has **Not on this device** for one machine.

## When two configurations set the same thing

Two configurations never fight over the same setting (the same Wi-Fi network, the same browser policy, the same
taskbar value). The stronger one wins: a device's own overrides, then its deepest folder up to the global level, then
the order of policies on a folder. Inside one policy, its own configurations beat the ones it inherits from its parent,
and otherwise the first in the list wins. The weaker configuration still applies everything else it sets. One that loses
every setting shows **Overridden**, and the device page names the configuration that won.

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
networks it added are removed.

## What each device shows

| State | Meaning |
|---|---|
| Applied | In place. A warning may come with it, such as a browser policy Chrome and Edge ignore on this device. |
| Pending | The device has not reported the current revision yet, often because it is offline. |
| Waits for sign-in | Applied for the users signed in; the others get it when they sign in. |
| Waits for the server | The device needs the Wi-Fi password and asks for it when it is connected. |
| Failed | The device tried and could not apply it; the reason is shown. **Retry** asks it to try again now. |
| Not applicable | It cannot apply here, such as a Wi-Fi network on a desktop without a Wi-Fi adapter. |
| Overridden | A stronger configuration sets everything this one sets. |
| Removing | The device is undoing it. |

A configuration that has failed on a device for an hour opens an alert on that device, which closes by itself once
nothing fails there. Failing configurations also show at the top of the device's Overview and of the Configurations
list.

## Passwords

A Wi-Fi password is stored encrypted on the server and is never shown again after you save it, to anyone; type a new
one to replace it. It is never part of a device's policy: the device asks the server for it over its connection when it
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
- **Permissions.** Creating, changing, and adding configurations to policies needs **Edit automation**, the same as
  editing policies. Viewing them needs **View devices**.
