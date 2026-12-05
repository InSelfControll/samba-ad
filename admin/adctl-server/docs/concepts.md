# Concepts

## POSIX identities and the ID range

A Linux host needs a numeric uid for every user and a gid for every group.
adctl keeps them **in AD** (the RFC 2307 attributes `uidNumber`, `gidNumber`,
`unixHomeDirectory`, `loginShell`), so every host sees the same numbers and
file ownership is portable. The hosts run SSSD with `ldap_id_mapping = false`:
they use the stored numbers instead of inventing their own.

Only accounts **with** these attributes appear in adctl. Built-in AD accounts
and plain Windows users have none and are left alone, on purpose.

Numbers are allocated by `adposix`, a tool on the domain controller:

- One range for the whole domain, uid and gid: **200000–299999**. Numbers
  below 200000 stay free for local accounts on the hosts.
- Allocation happens only on the DC that holds the PDC emulator role, inside a
  database transaction, so two administrators creating users at the same time
  can never get the same number.
- The next free numbers are stored in the domain itself, so a restored or
  rebuilt DC continues where it left off.

New users get `linux-users` (gid 200000) as primary group, `/home/<name>` and
`/bin/bash` unless you choose otherwise. Home directories are created on the
host at first login (mode 0700).

**Domain controllers → POSIX audit** lists objects with problems: numbers
outside the range, duplicates, `linux-*` groups with members that lack POSIX
attributes (those members would silently get nothing on Linux).

## Groups

Groups do two things:

1. They **carry rights**. The access policy names AD groups; a user has a right
   on a host because a group they are in is listed for that host.
2. They **carry the adctl role** (`linux-identity-admins`, `linux-identity-viewers`).

Conventions that keep the policy readable:

| Prefix | Used for | Example |
|---|---|---|
| `linux-login-*` | who may log in to a host group | `linux-login-production` |
| `linux-admins-*` | full sudo on a host group | `linux-admins-production` |
| `linux-app-*` | rights on an application's directories or commands | `linux-app-writers` |
| `linux-users` | default primary group | — |

Use global security groups with a `gidNumber` (the Groups page creates them
that way). Groups can contain groups; SSSD resolves the nesting, but keep it
shallow and POSIX-enabled at every level. **Group permissions** marks nested
groups and the POSIX audit flags members without attributes.

The Groups page also creates **distribution lists**: groups that carry a
mail address only, have no `gidNumber` and can never be named in the policy;
see [Distribution lists](/help/distribution-lists). A [team](/help/teams)
gets a security group `team-<slug>` and, optionally, a list. *Where* a user,
group or computer sits in the directory tree (its OU) grants nothing by
itself; see [Organization and OUs](/help/organization).

Removing someone from a group cuts their access for **new** sessions once the
hosts refresh their cache (see [Limits](/help/limits#how-fast-a-revocation-takes-effect)).
Sessions that are already open keep the groups they logged in with until the
user logs out.

## Policy

The access policy is one YAML file in the Ansible inventory,
`group_vars/all/access_policy.yml`. Its keys are **inventory groups** (host
groups); a host receives the union of the rules of every inventory group it
belongs to. Each rule is written exactly once; the roles derive everything
else from it.

```yaml
access_policy:
  linux_clients:                 # every managed host
    login_groups: [linux-login-all]
  production:                    # host group "production"
    login_groups: [linux-login-production]
    sudo:
      - group: linux-admins-production
        runas: ALL
        commands: [ALL]
      - group: linux-app-writers
        runas: root
        commands: [/usr/bin/systemctl restart app.service]
    directories:
      - path: /srv/app
        owner: root
        group: linux-app-writers
        mode: "2770"
        acl:
          - {group: linux-app-writers, perms: rwx}
          - {group: linux-app-readers, perms: rx}
```

### Login

`login_groups` lists the AD groups whose members may log in to the hosts of
that inventory group. On the host this is enforced by SSSD in the PAM account
phase, however valid the password or SSH key is. With the default
`access_provider = ad` the groups are rendered into `ad_access_filter` as the
nested membership of the groups' **DNs** (resolved in AD by the host itself at
every policy run), and SSSD also refuses disabled and expired accounts in that
phase, so a disabled user is stopped with an SSH key too. With
`access_provider = simple` the group **names** go into `simple_allow_groups`
and only password logins see the account state (the KDC checks it). The Policy
and Group permissions pages show which provider the hosts use. There is
deliberately no second mechanism (no `AllowGroups` in sshd, no `pam_access`):
one list, one place.

Because the `ad` filter names DNs, **moving or renaming a login group (or its
OU)** changes what the hosts must contain. adctl re-applies the policy to the
affected hosts at once when it performs the move (the answer names the job);
a move made with other tools is picked up by the hosts' hourly
`ad-access-filter.timer`. Until then, members of that group cannot log in to
those hosts - nothing is ever let in by a stale filter.

### Sudo

Each `sudo` rule names a group, an optional `runas` (default `root`), an
optional `nopasswd` flag (default: password required) and a non-empty list of
commands, each `ALL` or an absolute path. The rules are rendered into
`/etc/sudoers.d/50-ad-access-policy`, validated with `visudo -cf` before they
are installed. Sudo rules are never read from AD (`sudoers: files` on the
hosts).

### Directories and default ACLs

Each `directories` rule describes one directory: owner (default `root`), owning
group, mode (default `2770`, the setgid bit makes new files inherit the group)
and ACL entries, `group: perms`. ACL entries are applied twice: as **access**
ACLs on the directory itself and, unless `default_acl: false`, as **default**
ACLs, which new files and subdirectories inherit. Nothing is recursive: a rule
changes the directory it names and the future, not existing content. Changing
ownership of existing data is a migration with a reviewed map, not a policy
edit.

### Validation

The Policy page and the API reject what Ansible would reject, before anything
is written: unknown keys, invalid group names, relative sudo commands, the
system paths `/`, `/etc`, `/usr`, `/var`, `/home`, `/root`, any `recurse`
option, invalid ACL permissions or modes, and the same directory defined
differently by two inventory groups. The **effective policy per host** table
on the Policy page is computed with the same logic Ansible uses, so the
preview is exactly what will be applied.

### Login messages

`login_messages.yml`, next to the policy, holds the terminal text shown when
SSH refuses a **disabled** or **expired** account. It is not an access rule,
so it is shown read-only on the Policy page and edited in git. See
[Disable a user and what they see](/help/how-to#disable-a-user-and-what-they-see).

## Inventory and host groups

`hosts.yml` is the Ansible inventory: the managed hosts and the host groups
they belong to. `linux_clients` contains every managed client; below it sit
groups like `production` and `staging`; `samba_dcs` holds the domain
controllers (never treated as clients). A host can be in several groups and
gets the rules of all of them.

For each host the inventory also says how to reach it: the lab containers use
`podman exec`; machines added over SSH carry `ansible_host`, `ansible_user`,
`ansible_port`, `ansible_become` and a pinned `known_hosts` file. The Servers
page uses the same variables for its join-state probe (`adcli testjoin` on the
host), so what Ansible would do and what adctl shows always agree.

## Permissions by group

The policy is organised by **host group** (what a host allows). Administrators
usually ask the opposite question: *what does this group get, and where?*
**Group permissions** answers it by inverting the policy per AD group and
resolving inventory groups to concrete hosts through the inventory.

The overview lists every group that matters: all groups named anywhere in the
policy, every `linux-*` group in AD and the two adctl role groups. Per group it
shows gid, member count, on how many hosts it may log in, whether it has sudo
(**full** = a rule with `ALL`, **limited** = specific commands), its directory
rights (`rw`/`ro`) and its adctl role. The filter box works as a plain form
(`?q=`) and narrows the list as you type when JavaScript is on.

The detail page shows:

- **Members**, linking to users, with nested groups marked, and the groups
  this group is itself a member of. Users whose primary group this is count
  as members too.
- **Login access**: each `login_groups` entry naming the group, whether it
  applies to every managed host (`linux_clients`) or to one host group
  (direct), and the resolved hosts.
- **Sudo**: each rule with run-as user, commands, the NOPASSWD flag and the
  hosts it applies to.
- **Filesystem**: each directory with owner, group and mode, whether this
  group is the owning group, its ACL permissions and whether they are
  inherited as default ACL, and the hosts.
- **adctl role**, if the group is the admin or viewer group.
- **Where this comes from**: the exact `access_policy.yml` keys
  (`access_policy.production.sudo[0]`, …), so you know what to edit, with a
  link to the Policy page for administrators.

A group that the policy names but that does not exist in AD gets a **missing
in AD** badge: the rule is harmless but useless until the group is created.
A group that exists but is not in the policy is shown with the note that it
grants nothing.

The page is computed from the same data as the per-host effective policy and
the two are checked against each other in the test suite: for every host and
group, "G may log in to H" is the same answer on both pages.

## Jobs

Anything that runs a playbook or a backup is a **job**: Policy Preview, Apply +
commit, joining a host, the DC backup. A job runs one command at a time and
streams its output live to the job page (and to the API as server-sent
events); the output is also kept on disk, so you can read it later from the
Jobs page.

Jobs run one at a time per lane: all Ansible runs (preview, apply, join) share
one lane, backups have their own. Starting a second job in a busy lane is
refused with `409`, not queued. Apply + commit and a host join end with a git
commit of exactly the file they changed, authored as `adctl` with your user
name in the message.

## Audit

Every login attempt (including refused ones), every logout and every change
is written to an append-only log: timestamp, user, source IP, action, target,
result and a short detail. The Audit log page shows the most recent entries;
`GET /api/v1/audit?limit=` returns them as JSON. Entries never contain
passwords; the smoke test checks that no password used during a run appears in
the audit log, job logs or journal.
