# macOS clients — built, UNVERIFIED

**Status: built on 2026-12-04, never run on a Mac.** No Mac was available.
What exists is code, a role and unit tests against stand-ins for the macOS
tools. The tests show which commands are issued, in which order, and that the
join password is in none of their arguments. They cannot show that macOS
reacts as the role assumes. Nothing in this document is a test result on
macOS. The [checklist](#verification-checklist) at the end is what has to
happen on a real Mac before the word "unverified" can go.

## What is built

| Piece | Where |
|---|---|
| Ansible role `macos_client` | `ansible/roles/macos_client` |
| Routing: a host with `ad_client_platform: macos` gets this role instead of the Linux roles | `ansible/playbooks/linux-clients.yml` (`group_by`), `revoke-now.yml` |
| Onboarding: Darwin detection (`uname -s`, `sw_vers`), "Unverified platform" warning, preflight without Python (`nc` port check), inventory variable | `admin/adctl-core/src/osinfo.rs`, `admin/adctl-server/src/{ssh,onboard}.rs`, `templates/onboard.html` |
| In-app help | *macOS clients* (`/help/macos`) |
| Unit tests: 46 checks of the generated scripts against stub `dsconfigad`, `dscl`, `dseditgroup`, `script`, `chmod`, `chown` | `ansible/roles/macos_client/tests/run.sh` |
| Rust unit tests: Darwin detection, port-check command | `cargo test -p adctl-core osinfo`, `-p adctl-server ssh` |

`ansible-lint roles playbooks`: clean (production profile).

## How the role works

No Python is needed on the Mac. The role uses only Ansible's `raw` module
(first contact: `uname -s; sw_vers`) and `script` module. Four shell scripts
are rendered **on the controller** from templates into a private temporary
directory, copied to the Mac by the `script` module, run with `become`, and
deleted on both sides. Each prints `OK:` / `CHANGED:` / `ERROR:` lines; a task
is "changed" only when a `CHANGED:` line appears, so a second run reports no
change.

1. **`bind.sh`**
   - refuses a Mac without a local administrator besides root (break-glass)
     and a Mac bound to another domain;
   - `dsconfigad -add <domain> -computer <NAME> -username <join account> -ou
     <OU DN>` when not bound (the same delegated join account and
     `ad_computer_ou` as the Linux join);
   - then always: `dsconfigad -uid uidNumber -gid gidNumber -ggid gidNumber
     -mobile enable -mobileconfirm disable -localhome enable -useuncpath
     disable -shell /bin/zsh -alldomains disable -nogroups -passinterval 14`.
     `-uid/-gid/-ggid` make macOS use the RFC2307 attributes, so IDs equal the
     Linux hosts; `-nogroups` removes the default that makes Domain Admins
     and Enterprise Admins local administrators (hard rule 10).
2. **`access.sh`**: the service access groups `com.apple.access_ssh` and
   `com.apple.access_loginwindow`. The policy's `login_groups` are nested into
   them with `dseditgroup -o edit -a <group> -t group`. Local groups go in
   first (`admin` for SSH, `localaccounts` for the login window) so local
   administrators keep access; every wanted group must resolve **before** an
   access group is created or changed (an access group restricts the service
   as soon as it exists). Groups the role added earlier and that left the
   policy are removed; groups it did not add are never touched
   (bookkeeping in `/var/db/adctl`).
3. **`sudoers.sh`**: `/private/etc/sudoers.d/50-ad-access-policy`, rendered
   from the **same template** as on Linux
   (`roles/access_policy/templates/sudoers.j2`), installed only after
   `visudo -cf` accepted it.
4. **`directories.sh`**: for each managed directory `mkdir`, `chown`, `chmod`
   and one ACL entry per group: `chmod +a "group:<g> allow <perms>[,file_inherit,
   directory_inherit]"`. `rwx` maps to `read,readattr,readextattr,readsecurity` /
   `write,append,delete_child,writeattr,writeextattr` / `execute`. Never
   recursive. Existing entries of the same group are replaced, entries of
   other principals are left alone.

## The join password: where it is exposed

`dsconfigad` accepts a password only as `-password <pw>` (an argument, visible
in `ps` to every user of the Mac while the command runs) or from an
interactive prompt on a terminal. There is no stdin or file option.

Default (`macos_join_password_method: pty`): `dsconfigad` is started without
`-password` under `/usr/bin/script -q /dev/null`, which gives it a
pseudo-terminal; the password is written to that terminal. Exposure:

| Where | Exposed? |
|---|---|
| Arguments of any process, on the controller or the Mac | no (unit-tested with the stub: `-password` absent, the password in no recorded argument, its hash equal at the receiving end) |
| The rendered `bind.sh` (base64 of the password) | a 0700 file in a 0700 temporary directory on the controller, and in Ansible's remote temporary directory of the SSH user on the Mac, for the duration of the task; removed afterwards |
| Ansible output and logs | no (`no_log` on the render task; the script prints no secret) |

**Unverified assumption:** that `dsconfigad` reads the prompt answer from the
pseudo-terminal `script` provides when `script`'s own stdin is a pipe. If it
does not, set `macos_join_password_method: argv`. That uses `-password`, and
the join account's password is then visible in the Mac's process list for the
few seconds the bind takes. The join account is delegated to create computer
objects in its OU and nothing else, which limits what a leaked password is
worth; rotate it afterwards if the Mac has other users.

A keychain was considered and rejected: `security` can store a secret, but
`dsconfigad` cannot read one from it, so the password would still have to
become an argument.

## Known differences from Linux

- Home directories are local (`/Users/<name>`); `unixHomeDirectory` is not
  used. Mobile accounts cache the credentials for offline logins, with the
  same caveat as SSSD: a disabled account keeps working offline until the Mac
  reaches a DC again.
- sudo command paths in the policy are Linux paths; only rules whose command
  exists on macOS (or `ALL`) are useful there.
- Login messages for disabled/expired accounts are not implemented.
- `local_breakglass` is not applied; the role only insists that a local
  administrator exists.
- "Revoke now" on a Mac runs `dscacheutil -flushcache` and, if asked, `pkill
  -KILL -u <user>`.
- The Ansible `become` on macOS needs passwordless sudo for the SSH user or
  the password given at onboarding, as on Linux.

## Verification checklist

Run on the first Mac (record macOS version and results in
`tests/results/`):

1. Onboarding over SSH detects `macOS <version>`, shows the warning, preflight
   green (SRV, clock, DC ports).
2. Join job: `CHANGED: bound to <domain> as <NAME> in <OU DN>`; the computer
   object is in that OU; `dsconfigad -show` lists the options above.
3. While the bind runs, `ps -axo args | grep dsconfigad` on the Mac shows no
   password (pty method). If the bind hangs or fails at the prompt, note it
   and retry with `macos_join_password_method: argv`.
4. `id <AD user>`: uid and gid equal `adposix show <user>` and a Linux client.
5. SSH and login window: a user in a login group gets in; a user outside is
   refused at both; a local administrator still gets in at both.
   `dseditgroup -o read com.apple.access_ssh` lists `admin` and the login
   groups as nested groups.
6. `sudo -l` for a member of a sudo group shows the policy's rules; Domain
   Admins get none; `visudo -c` is clean.
7. A managed directory: owner/group/mode as in the policy, `ls -led` shows one
   ACL entry per group with `file_inherit,directory_inherit`, a file created
   inside is group-accessible.
8. Second run of the job: no `CHANGED:` line, `changed=0`.
9. Remove a login group from the policy and apply: it disappears from the
   access groups; `admin` stays.
10. Disable the user: refused online; with the network off the mobile
    account still logs in (documented caveat).
11. Revoke now with "end sessions": the user's processes are gone.
12. Reboot the Mac; repeat 4 and 5.

Until then: do not put production Macs under this role.
