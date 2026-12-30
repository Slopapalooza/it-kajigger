# Who runs IT-Kajigger

One maintainer runs this project and makes every decision about it. This page says who has access to what, what each
role does, and what happens if the maintainer is gone.

## Members

| Member | Role | Access |
|---|---|---|
| [@Slopapalooza](https://github.com/Slopapalooza) | Maintainer | Everything in the table below |

Nobody else has write access to the repository, or to anything a release depends on.

| Sensitive resource | What it allows |
|---|---|
| The GitHub account, with two-factor sign-in | Changing the source, the settings, and the release pages |
| The release key, kept offline and never on GitHub | Signing a release. Servers install nothing without that signature |
| The container images on ghcr.io | Publishing server and updater images |
| Private vulnerability reports | Reading reports before a fix is out |
| itkajigger.com | The demo site |

[docs/threat-model.md](docs/threat-model.md#7-the-release-key-or-the-github-account) says what a thief could do with
the first two.

## Roles

**The maintainer**

- decides what gets built, and reviews and merges every change;
- builds, signs, and publishes releases;
- answers issues within a week;
- handles vulnerability reports as [SECURITY.md](SECURITY.md) promises, and publishes the advisories;
- keeps the release key and the accounts safe.

**Contributors** report bugs, suggest changes, and send pull requests. This takes a GitHub account and no permission
from anyone. [CONTRIBUTING.md](CONTRIBUTING.md) says how, and what a change needs. A contributor has no access to
anything in the table above.

**AI tools** write most of the code under the maintainer's direction, through the maintainer's account.
[docs/development.md](docs/development.md) says how that code is checked. A person signs every release.

## How decisions are made

Discussion happens in public, in issues and pull requests. Security problems are the exception, until a fix is out.
The maintainer has the last word and gives the reason.

GitHub refuses a change to `main` that did not come through a pull request or did not pass the four required checks,
from the maintainer too.

## Becoming a maintainer

There is no second maintainer yet. Someone who has sent several good changes and wants to review those of others can
ask in an issue. A new maintainer needs two-factor sign-in on GitHub, gets no more access than the work needs, and is
added to this page. Access that is no longer needed is removed.

## If the maintainer is gone

Nobody else can publish a release today. Installed servers go on working, but get no more updates or security fixes.
Everything needed to carry on is public: anyone may fork the project under the AGPL-3.0 and publish releases signed
with a key of their own. Each server then has to be moved to the new project by hand, because it accepts only the key
it was built with ([docs/self-update.md](docs/self-update.md#12-a-lost-or-stolen-release-key)).
