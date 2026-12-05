# How-to guides

Each guide is one task, start to finish, with how to verify the result.
Everything here needs the **admin** role unless it says otherwise.

## Create a user

1. **Users → New user.** Enter the user name (lower case, letters, digits,
   `_ . -`, up to 32 characters), a password, given name and surname.
   Optionally pick a primary group and set home directory and shell; the
   defaults are `linux-users`, `/home/<name>` and `/bin/bash`.
2. **Create user.** adctl creates the AD account and allocates the next free
   uid in the range. The password is checked by the AD password policy; a
   rejected password shows the policy's message and nothing is created.
3. **Verify:** the user appears in the table with uid, gid, home and shell.
   On a host, `id <name>` resolves within the cache window.

The new user can log in **nowhere** yet: a login needs a login group. Continue
with [Grant login on staging](#grant-login-on-staging) or add the user to an
existing login group on **Groups**.

To let a user set their own password at first login, use **Reset password**
with *Must change at next login* ticked.

## Grant login on staging

Login rights are per host group, through an AD group named in the policy.

**If a login group for staging already exists** (the policy section `staging`
lists it under *Login groups*): **Groups →** find the group → **Add member →**
type the user name → **Add**. Done; no playbook run is needed. The host picks
it up within its cache window (minutes).

**If it does not exist yet:**

1. **Groups → New group**, e.g. `linux-login-staging`. Add the users.
2. **Policy →** section `staging` → *Login groups*: add `linux-login-staging`
   (space separated) → **Save**. If the section does not exist, create it with
   **Add section** first; the dropdown lists inventory groups without a
   section.
3. **Preview (check + diff)**: a job runs the client playbook in check mode and
   shows what would change on each host (`ad_access_filter` in
   `/etc/sssd/conf.d/50-ad-access-filter.conf`, or `simple_allow_groups` in
   `sssd.conf` with the `simple` provider).
4. **Apply + commit**: the same run for real, then a git commit of
   `access_policy.yml`.
5. **Verify:** **Group permissions → linux-login-staging** lists the staging
   hosts under *Login access*. On the host, `ssh user@host` works and the Audit
   log shows `policy.replace` and `job.policy_apply`.

## Give sudo for one command

1. **Groups:** create or pick the group, e.g. `linux-app-writers`, and add the
   users.
2. **Policy →** the section of the host group → **Sudo rules → Add sudo
   rule**: AD group, run-as user (default `root`), tick *NOPASSWD* only if the
   command must run without a password prompt, and one command per line as an
   absolute path, e.g. `/usr/bin/systemctl restart app.service`. `ALL` is
   accepted only when you really mean full sudo.
3. **Preview**, then **Apply + commit**. The rule lands in
   `/etc/sudoers.d/50-ad-access-policy` after a `visudo -cf` check.
4. **Verify:** **Group permissions →** the group shows the rule with its hosts
   and *limited* sudo. On the host, `sudo -l` as a member lists exactly that
   command.

The users still need a login group for the same hosts; the Group permissions
page says so when a group has sudo but no login.

## Grant read-only access to a directory

1. **Policy →** section of the host group → **Directories → Add directory
   rule**. Path (not `/`, `/etc`, `/usr`, `/var`, `/home` or `/root`), owner
   (default `root`), the owning group (the writers), mode (default `2770`).
   Under *ACL entries* add one line per group: `linux-app-writers:rwx` and
   `linux-app-readers:rx`. Leave *Also apply as default ACL* ticked so new
   files inherit the entries.
2. **Preview**, then **Apply + commit**. The playbook creates the directory if
   missing, sets owner/group/mode and the access and default ACLs. It never
   recurses into existing content.
3. **Verify:** **Group permissions → linux-app-readers** shows the directory
   with `ro`, ACL `rx` + default, and the hosts. On the host, `getfacl
   /srv/app` lists `group:linux-app-readers:r-x` and
   `default:group:linux-app-readers:r-x`.

Readers also need a login group on those hosts to reach the directory over SSH.

## Disable a user and what they see

1. **Users →** the user → **Disable** → confirm. The AD account is disabled at
   once; the user is listed greyed out with the *disabled* badge. **Enable**
   reverses it.
2. **Verify** on the Domain controllers page that replication is fine: a host
   bound to the second DC sees the change after replication (seconds).

What the user sees depends on the host's connection to the DCs. These are
measured results, not expectations:

| Situation | Terminal |
|---|---|
| Online, disabled account, correct **or wrong** password | `Your account is disabled. Contact IT.` then `Permission denied` |
| Online, enabled account, wrong password | `Permission denied` only |
| Online, enabled account not in a login group | `Permission denied` only (refused by the policy, no text) |
| Online, `accountExpires` in the past | `Permission denied. Server message: Your account has expired. Contact IT.` |
| **Offline** (no DC reachable), disabled account that logged in before | login **succeeds** with cached credentials until the host reconnects or the cached password expires (one day by default) |

The texts come from `login_messages.yml` (Policy page, bottom). They reach the
user only over SSH keyboard-interactive authentication, which the client
playbook enables; password and key authentication are untouched.

**The `reveal_before_password` trade-off.** The Kerberos KDC reports a disabled
account *before* checking the password, so the disabled text is shown to
anyone who knows the user name. The default (`true`) accepts that: the same
fact is already visible to anyone who can run `kinit` against the DC, and the
text helps the legitimate user. Setting `reveal_before_password: false`
installs the generic `refused` text ("Login refused. Contact IT.") instead;
the *presence* of a message still differs from a wrong-password attempt, only
the wording is neutral. A locked-out account (lockout threshold reached) gets
the same text as a disabled one.

To cut an **open** session immediately, disabling is not enough: use
[Revoke now](#revoke-now) with *Also end running sessions*.

## Revoke now

Taking access away has two parts: the change in AD (disable the account,
remove it from a group) and each Linux server noticing it. New logins follow
at once, other lookups within the revocation window, and sessions that are
already open keep their access until they end
([details](/help/limits#how-fast-a-revocation-takes-effect)). **Revoke now**
closes that gap on every server in one step.

1. Make the change first: **Users → Disable**, or remove the user from the
   group on the **Groups** page. adctl then offers *Apply on all servers
   now?* right on that page. The same action is always available as
   **Users →** the user → **Revoke now**.
2. Optionally tick **Also end running sessions**. Without it only the caches
   are refreshed; with it every session and process of that user is ended on
   every server (`loginctl terminate-user`, then `pkill`). Unsaved work of
   the user is lost, so adctl asks for confirmation.
3. **Apply on all servers now** starts a job. It first replicates the change
   to every DC, then runs on every Linux server in the inventory, over the
   same connection the policy uses: `sss_cache -u <user>` (and `-g <group>`
   for the group the user was removed from).
4. **Read the job output.** Each server reports one line
   (`REVOKE-NOW <server>: … processes of the user before: 3, after ending
   sessions: 0`). A server that could not be reached is listed as
   `UNREACHABLE` and the job ends as failed, so it cannot be overlooked; all
   other servers were still processed. Such a server follows by itself when
   it is back, or run Revoke now again.

Revoke now changes nothing in AD and grants nothing: it only makes servers
re-read what AD already says. Local accounts (root, the break-glass user)
are refused. It is written to the audit log with the user, the groups and
whether sessions were ended.

API: `POST /api/v1/users/{name}/revoke-now` with
`{"groups": ["<group>"], "kill_sessions": false}`; ending sessions also needs
`"confirm": "<user name>"`. The answer is the job.

## Add a Linux server over SSH

Prerequisites on the machine: SSH access as root or as a user with sudo,
Python 3 (installed for you if missing), and DNS that resolves the AD domain
(the SRV records of the domain controllers). Supported families: RHEL/Rocky
(`dnf`), Debian/Ubuntu (`apt`), openSUSE/SLES (`zypper`, not yet tested).

1. **Servers → Add machine over SSH.** Inventory name (becomes the AD computer
   name), SSH host or IP, port, user, and either a **one-time password** or
   *adctl's key is already authorized*. Tick the inventory group(s); the first
   one carries the SSH connection variables. **Scan.**
2. **Confirm the fingerprint.** adctl shows the host-key fingerprints it
   scanned. Compare with the machine
   (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) and press **Confirm**.
   adctl pins the key, installs its own public key in the user's
   `authorized_keys` (the password is used once, then only the key), reads
   `/etc/os-release`, installs `python3` and `dig` if needed and runs the
   **preflight checks on the target**: SRV lookup of `_ldap._tcp.<domain>`,
   clock offset against the DC host (must be under 300 s), TCP reachability of
   ports 88, 389, 445 and 464 on every DC from the SRV answer. The page shows
   the OS and the check table; a failed check stops here with the reason.
3. **Join.** The host is written to `hosts.yml` under the chosen group with its
   connection variables, and the client playbook runs for this host only as a
   streamed job: break-glass account, `adcli join` with the delegated join
   account, SSSD, PAM/NSS, the login messages, sudoers and directories. On
   success the inventory change is committed.
4. **Verify:** **Servers** shows the host as **joined** (probe: `adcli
   testjoin` over SSH) with its login and sudo groups; a user in a login group
   can log in.

**Add lab container** on the same page does the same for a container on this
machine, without the SSH steps.

If a step fails, see [Troubleshooting](/help/troubleshooting#a-preflight-check-failed).

## Check DC health and run a backup

**Domain controllers** reads live data from every configured DC: `dc-health`
output (healthy/unhealthy), the replication summary (`samba-tool drs showrepl
--summary`), FSMO role owners, the backup bundles with age and checksum, and
the POSIX audit.

Backups must be set up once: an encryption key (generated by adctl with a
one-time private-key download, or your own public key), optionally an
off-host rsync target and a daily schedule — all on **Domain controllers →
Backups**, described in [Backups and restore](/help/backups). Until then the
page shows **Set up backups** instead of *Run backup now*.

To back up now: **Run backup now.** A job runs the backup script
(`samba-tool domain backup offline` inside the DC, encrypted with GPG, copied
off the DC host when a target is configured); when it finishes, the newest
bundle appears at the top with its age and `.sha256` checksum, and the Backups
page shows the run's result. The Dashboard tile turns yellow when backups are
not set up, local-only, or older than two days.

A backup is only as good as its restore. Test restores in an isolated network
on a schedule ([Test a restore](/help/backups#test-a-restore)); a copy of the
live database volume is **not** a verified backup.

## Add a Windows machine

See [Add a Windows machine](/help/windows): pre-stage the account on
**Servers → Add Windows machine**, download the join script once, run it in
an elevated PowerShell on the machine, and watch the Servers page report
*joined*. If WinRM is enabled on the machine, adctl can run the script there
itself ([remote mode](/help/windows#remote-mode-winrm)).

A Mac is added like a Linux server, over SSH; the platform is built but
unverified, see [macOS clients](/help/macos).

## Put Linux servers into their own OU

Example: an OU `ProdApps` for the production application servers.

1. **Servers → Add machine over SSH** (or *Add lab container*).
2. Under *OU for the computer account* choose the parent, for example
   `Computers / Linux`, and type `ProdApps` into *…or create a new OU inside
   it*. The OU may equally live elsewhere, e.g. under an OU `Servers`.
3. Continue as usual. adctl creates the OU, lets `svc-linux-join` join
   machines into it, writes `ad_computer_ou` for the host into the inventory,
   and the join creates the computer account there.

A server that is already joined: open [Organization](/help/organization),
select the OU it is in, tick the computer and move it. The server needs no
change. To send every new machine of an inventory group to the OU, use
**Servers → Where Linux machines join**.

## Create a team

**Teams → New team**: name, optional mail list, manager, members. The wizard
creates the OU, the group `team-<slug>` and the list. Then name
`team-<slug>` in the policy to give the team access. Details:
[Teams](/help/teams).

## Read the audit log

**Audit log** lists the most recent events, newest first: time (UTC), user,
source IP, action (`login`, `user.create`, `group.member_add`,
`policy.replace`, `job.policy_apply`, `host.add`, `job.dc_backup`, …), target,
result (`ok`, `denied`, `error`) and a detail. Refused logins are recorded with
`result: denied`, so repeated failures from one address are visible. The log
is append-only on disk (`audit.jsonl`) and also goes to the system journal
(`journalctl -u adctl`). Viewers can read it; nobody can edit it from the app.

For scripts: `GET /api/v1/audit?limit=1000` returns the same entries as JSON.
