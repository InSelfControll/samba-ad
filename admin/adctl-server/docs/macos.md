# macOS clients

> **Built, not verified.** The macOS support described here was written
> without a Mac to test on. Its logic is unit-tested against stand-ins for the
> macOS tools, which shows that adctl issues the commands described below, not
> that macOS reacts as expected. Treat the first Mac as a pilot: keep a local
> administrator session open while the join runs and work through the
> [checklist](#verification-checklist) afterwards.

## What it does

A Mac is added like a Linux server: **Servers → Onboard a machine over SSH**
(Remote Login must be on, and the SSH user must be an administrator). adctl
detects macOS (`uname` / `sw_vers`), shows an *Unverified platform* warning,
runs the same preflight (DNS SRV, clock, DC ports) and adds the host to the
inventory with `ad_client_platform: macos`. The playbook then applies the
role `macos_client` instead of the Linux roles:

| Step | macOS mechanism | Linux counterpart |
|---|---|---|
| Join | `dsconfigad -add <domain> -computer <NAME> -ou <OU>` with the delegated join account | `adcli join` |
| Same UID/GID as on Linux | `dsconfigad -uid uidNumber -gid gidNumber -ggid gidNumber` | `ldap_id_mapping = false` |
| No AD group is a local admin | `dsconfigad -nogroups` | no Domain Admins rule in sudoers |
| Offline logins | mobile accounts (`-mobile enable`) | SSSD cached credentials |
| Who may log in | the policy's login groups nested into `com.apple.access_ssh` and `com.apple.access_loginwindow` | `simple_allow_groups` |
| sudo | `/private/etc/sudoers.d/50-ad-access-policy` from the same template, checked with `visudo` | the same file under `/etc/sudoers.d` |
| Managed directories | owner, group, mode and `chmod +a` entries with `file_inherit,directory_inherit` | POSIX ACLs with default entries |

No Python is needed on the Mac: the role only uses Ansible's `raw` and
`script` modules.

## What is different from Linux

- **Home directories** are local (`/Users/<name>`); the `unixHomeDirectory`
  from AD is not used.
- **sudo command paths** in the access policy are Linux paths
  (`/usr/bin/systemctl …`). A rule only works on a Mac if its command exists
  there; `ALL` rules work everywhere.
- **Local administrators keep access.** The local `admin` group is put into
  the SSH access group and all local accounts into the login-window group
  before any AD group, and the role refuses to bind a Mac that has no local
  administrator.
- **Login messages** for disabled accounts are not implemented on macOS.
- **Revoke now** flushes the directory cache (`dscacheutil -flushcache`) and
  can end the user's processes; unverified like the rest.
- **The join password.** `dsconfigad` only takes a password as a command-line
  argument or from an interactive prompt. adctl answers the prompt through a
  pseudo-terminal (`script -q /dev/null dsconfigad …`), so the password is in
  no process list. If that turns out not to work on your macOS version, the
  role variable `macos_join_password_method: argv` uses `-password`, which
  shows the join account's password in the Mac's process list for the few
  seconds `dsconfigad` runs. The join account can only create computer
  accounts in its OU.

## Verification checklist

Do these on the first Mac and record the results; until then the platform
stays "unverified".

1. Onboarding detects *macOS <version>* and shows the warning; preflight is
   green.
2. The join job ends without error and prints `CHANGED: bound to <domain>`.
   `dsconfigad -show` lists the domain, *Create mobile account at login =
   Enabled*, *UID Mapping = uidNumber*, *Allowed admin groups = not set*.
3. `ps` on the Mac during the join shows no password (pty method).
4. `id <ad user>` shows the **same uid and gid as on a Linux server**.
5. An AD user in a login group can log in over SSH and at the login window;
   a user outside the login groups is refused at both; a local
   administrator can still do both.
6. `sudo -l` as a member of a sudo group shows the policy's rules; a user
   outside gets none. Domain Admins get nothing unless the policy says so.
7. A managed directory has the owner, group and mode from the policy;
   `ls -led <dir>` shows one entry per group with `file_inherit,
   directory_inherit`; a new file inside is accessible to the group.
8. Running the job a second time reports no `CHANGED:` line.
9. Disable the user in adctl: a new login is refused while a DC is
   reachable; with the network unplugged the mobile account still logs in
   (the same documented caveat as on Linux).
10. Revoke now reports the Mac and, with *end sessions*, the user's
    processes are gone.

Report what differs; the role is in `ansible/roles/macos_client` and its unit
tests in `tests/run.sh` next to it.
