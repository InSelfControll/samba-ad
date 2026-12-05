# Glossary

## Identity

**Active Directory (AD)** — Samba's implementation of the Microsoft directory:
users, groups, computers, Kerberos and DNS in one database, replicated between
domain controllers.

**Domain controller (DC)** — a server running the AD database. adctl's lab has
two (`dc1`, `dc2`); the first one is the primary adctl talks to.

**PDC emulator** — the FSMO role of the DC that is authoritative for password
changes and, here, for allocating POSIX ids. `adposix` allocates only there.

**FSMO roles** — "flexible single master operations": five roles each held by
exactly one DC at a time. The Domain controllers page lists their owners.

**POSIX attributes** — `uidNumber`, `gidNumber`, `unixHomeDirectory`,
`loginShell` on an AD object (RFC 2307). Only objects with them exist for
Linux.

**ID range** — the block of uid/gid values adctl may allocate: 200000–299999.

**adposix** — the tool on the DC that creates POSIX users and groups, allocates
ids and audits the directory. adctl calls it for every identity change.

**Primary group** — the group whose gid a user's new files get; `linux-users`
by default. Primary-group members are not listed in the group's `member`
attribute, which is why Group permissions counts them separately.

**Nested group** — a group that is a member of another group. SSSD resolves
nesting when every level is POSIX-enabled.

**Break-glass account** — a local administrator on every host, independent of
AD, so a broken directory can never lock you out. It is excluded from SSSD
lookups so an AD account with the same name cannot shadow it.

**Organizational unit (OU)** — a folder in the directory tree. Orders
objects, is the target of Windows GPO links and of the join delegation;
grants no access by itself. See [Organization and OUs](/help/organization).

**Distribution list** — a group with a mail address and no `gidNumber`;
mail only, never usable in the policy. See
[Distribution lists](/help/distribution-lists).

**Team** — an OU plus a security group `team-<slug>`, an optional
distribution list and a manager, created together. See [Teams](/help/teams).

**GPO link** — the attachment of a Windows Group Policy object to an OU or
the domain. See [GPO links](/help/gpo-links).

## Access

**Access policy** — `access_policy.yml`: login groups, sudo rules and
directory rules per inventory group. The single source of Linux access rules.

**Inventory** — Ansible's `hosts.yml`: the managed hosts and the host groups
they belong to, plus how to reach each host.

**Inventory group / host group** — a group of hosts in the inventory
(`production`, `staging`). `linux_clients` contains every managed client;
`samba_dcs` the domain controllers. Policy keys are inventory groups.

**Login group** — an AD group listed under `login_groups`; its members
(nested too) may log in to the hosts of that inventory group. SSSD enforces it
as `ad_access_filter` of the groups' DNs (`access_provider = ad`, default) or
as `simple_allow_groups` (`simple`).

**Access provider** — how SSSD decides login access on a host: `ad` (filter
on the group DNs plus the account state: disabled/expired accounts are refused
for key logins too) or `simple` (group names only). Set per inventory with
`sssd_access_provider`; shown on the Policy page.

**Effective policy** — what one host actually gets: the union of the rules of
all its inventory groups. Shown per host on the Policy page.

**Permissions by group** — the same policy read per AD group: which hosts,
which sudo rules, which directories a group grants, with members and sources.

**Sudo rule** — group, run-as user, commands (absolute paths or `ALL`),
optional NOPASSWD. Rendered into `/etc/sudoers.d/50-ad-access-policy`.

**Directory rule** — path, owner, group, mode and ACL entries for one managed
directory. Never recursive.

**ACL / default ACL** — POSIX access control lists. An *access* ACL applies to
the directory itself; a *default* ACL on a directory is inherited by files and
subdirectories created inside it.

**Setgid directory (mode 2770)** — new files inside inherit the directory's
group instead of the creator's primary group.

**Login messages** — the texts shown when SSH refuses a disabled or expired
account (`login_messages.yml`); not an access rule.

**Role (adctl)** — admin (read-write) or viewer (read-only), decided by two AD
groups at login.

## Hosts

**SSSD** — the service on each Linux host that talks to AD for users, groups
and authentication, caches answers and enforces the login groups.

**Join** — registering a host in AD (`adcli join`): a computer account, a
keytab on the host, DNS records. **testjoin** checks that the keytab still
works; adctl's Servers page runs it to show the join state.

**Join state** — `joined`, `not joined`, `unreachable` (the host did not
answer), `unknown` (no usable connection or the probe itself failed); DCs show
`DC healthy` / `DC unhealthy` instead.

**Onboarding** — the three-step wizard for adding a machine over SSH: scan the
host key, confirm the fingerprint (adctl installs its key, detects the OS and
runs the preflight checks), join.

**Preflight checks** — tests run on the machine before a join: SRV lookup of
the domain, clock offset below 300 s, TCP ports 88/389/445/464 on every DC.

**Host key / fingerprint** — the SSH server's identity. adctl pins it on first
confirmed contact (trust on first use) and refuses a changed key later.

**Revocation window** — `sssd_revocation_window`, the longest time a Linux
server may keep answering from cached identity data after AD changed while it
can reach a DC: 300 s by default. Every SSSD cache timeout is derived from it.
A new login does not wait for it. See
[how fast a revocation takes effect](/help/limits#how-fast-a-revocation-takes-effect).

**Revoke now** — a job that makes every Linux server drop what it has cached
about one user (and, if asked, ends the user's sessions).

**Mail contact** — an AD `contact` object: an outside mail address that can
be a member of a distribution list. Not an account.

**Offline credentials** — passwords SSSD cached from earlier online logins so
users can log in while no DC is reachable; they expire after one day by
default.

## Operations

**Job** — one playbook or backup run with streamed output and a history entry.
Jobs run one at a time per lane (Ansible, backup).

**Preview** — the client playbook in check mode with diff: shows what Apply
would change without changing it.

**Apply + commit** — the client playbook for real, followed by a git commit of
the policy file.

**Backup bundle** — an offline Samba domain backup, GPG-encrypted, with a
`.sha256` checksum, stored off the DC host. Listed on the Domain controllers
page.

**Replication** — the DCs exchanging changes; `drs showrepl` summarises it.
A change made on one DC is visible on the other after seconds.

**Audit log** — the append-only record of who did what in adctl, with time,
source address and result.

**CSRF token** — the per-session secret every state-changing request must
carry, so another site cannot make your browser act in adctl.
