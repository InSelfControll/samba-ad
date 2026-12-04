# Linux clients

Playbook `ansible/playbooks/linux-clients.yml` runs, in order:

1. **`local_breakglass`**: local emergency admin (password hash + SSH keys
   from vault, local sudoers file). It runs first so a broken SSSD/PAM change
   can't lock you out.
2. **`ad_client_join`**: packages, `krb5.conf`, `adcli join` with the delegated
   `svc-linux-join` account (password on stdin, `no_log`), keytab `0600 root`.
3. **`sssd_client`**: `sssd.conf` validated with `sssctl config-check` before it
   is installed, PAM/NSS (RHEL: authselect custom profile `ad-sssd` derived from
   `sssd`, `with-mkhomedir` + `oddjobd`; Debian: `pam-auth-update` profile
   `ad-sss` + `mkhomedir`), `sudoers: files`, the sshd keyboard-interactive
   drop-in and the account-state [login messages](#login-messages).
4. **`access_policy`**: sudoers (validated with `visudo -cf`) and managed
   directories with access and default ACLs, never recursive.

Tested on Rocky Linux 9 (SSSD 2.9), Debian 13 (SSSD 2.10), Ubuntu 20.04
(SSSD 2.2) and openSUSE Leap 15.6 (SSSD 2.10, `pam-config`, AppArmor enforcing). A second run
produces `changed=0` (test B09).

## Login access policy: decision

**SSSD `access_provider = simple` + `simple_allow_groups`**, generated from
`access_policy`. Chosen over:
- `access_provider = ad` + `ad_access_filter`: LDAP filter strings are harder
  to review and to derive from the data model.
- `sshd AllowGroups` / `pam_access`: they would be a second mechanism doing the
  same job, which the brief rules out.

Unauthorized users are rejected in the PAM account phase. Test B02 checks 9
user/host combinations across production and staging.

<a name="gpo"></a>
### SSSD and AD GPO access control

SSSD evaluates Windows logon-rights GPOs (*Allow log on locally*, *Deny log on
through RDS*, …) **only** with `access_provider = ad`, where the default is
`ad_gpo_access_control = enforcing`. With the `simple` provider no GPO is
evaluated. The template still sets `ad_gpo_access_control = disabled`
explicitly, so a future switch to the `ad` provider can't silently start
enforcing Windows GPOs on Linux. Windows GPO administration stays separate
([windows-administration.md](windows-administration.md)).

## Identity

`ldap_id_mapping = false`, `ldap_schema = ad`, `use_fully_qualified_names = false`.
Test B01 checks that `alice` is `uid=200000 gid=200000` on Rocky 9, Debian 13
and in AD.

Short names mean an AD account and a local account with the same name would
collide. Mitigations: `filter_users/filter_groups` for root, the break-glass
user and the admin groups, and `adposix audit --existing <host passwd>` during
migration.

## Home directories

Created on first login from `unixHomeDirectory`, mode 0700, owned
`user:primary-group` (test B03). On RHEL it's done by `pam_oddjob_mkhomedir`,
so SELinux labels are correct. On Debian it's `pam_mkhomedir`.

<a name="revocation"></a>
## Cache, revocation and offline behaviour

### One variable: `sssd_revocation_window`

`sssd_revocation_window` (seconds; **300** by default, 60 in the lab) is the
longest time a host that can reach a DC may keep answering from cached
identity data after AD changed. Every SSSD cache time is derived from it in
`roles/sssd_client/defaults/main.yml`; do not set them one by one. The old
name `sssd_entry_cache_timeout` is still honoured as the window when the new
variable is not set.

| `sssd.conf` | Derived value | at 300 s | at 60 s | Why |
|---|---|---|---|---|
| `entry_cache_timeout` | window / 2 | 150 | 30 | a cached user/group entry is at most this old |
| `[nss] memcache_timeout` | window / 2 | 150 | 30 | the in-memory copy in each process may add this much; together ≤ window |
| `refresh_expired_interval` | ¾ of `entry_cache_timeout` | 112 | 22 | background refresh before entries expire |
| `[pam] pam_id_timeout` | min(5, window / 4) | 5 | 5 | one login's PAM phases share one lookup |
| `[pac] pac_lifetime` | = `pam_id_timeout` | 5 | 5 | **root cause 1**, below |
| `[pam] pam_initgroups_scheme` | `always` (SSSD ≥ 2.5.1) | | | **root cause 2**, below |

Unchanged: `cache_credentials = true`, `offline_credentials_expiration` 1 day,
`offline_failed_login_attempts`/`_delay` 3 / 5 min,
`krb5_store_password_if_offline = false`.

### What was wrong (investigated with SSSD debug logs on the pilot VMs)

The earlier measurements (0–1 s usually, 109 s, 255 s, once > 10 min) had
three separate causes. None of them was the entry cache.

1. **`pac_lifetime` (default 300 s).** When a user authenticates, SSSD's AD
   provider stores the PAC of the Kerberos ticket. For the next 300 s it
   answers the group lookup of a login **from that stored PAC without asking
   a DC**. In the debug log the initgroups request of the first login after a
   removal shows the removed group's SID and no LDAP search at all. Result:
   the **first new session after a revocation still had the old groups** if
   the user had logged in during the previous five minutes; the login after
   that was correct. Measured on both pilot VMs before the fix: 6–7 s in
   every one of 40 trials (the first login was always stale, the next one
   outside `pam_id_timeout` was right).
2. **`pam_initgroups_scheme = no_session`** (default since SSSD 2.5.1). While
   the user **still has a session** on the host, a login does not refresh the
   groups online at all; new sessions get the cached groups until the cache
   entry expires. Measured on adpilot-rocky (SSSD 2.9.9) with one session of
   the user open: **281 s and 288 s** until a new session lost the group (the
   255 s of the first pilot run). Ubuntu 20.04 (SSSD 2.2.3) predates the
   option: 7–10 s there.
3. **AD replication.** A client bound to the other DC sees a change only after
   that DC has it. Measured dc1 → dc2 on the pilot: 0.5–5.4 s in 80
   membership changes (Samba checks for changes to announce every 5 s). The
   scheduled fallback is every 5 minutes. A DC that was down or whose
   replication is broken answers with old data for as long as that lasts;
   nothing in `sssd.conf` can fix that. This is the most likely explanation
   of the "> 10 min" case in the lab: it happened right after the tests that
   stop and recreate DCs, and it ended when SSSD restarted (and reconnected).
   It could not be reproduced afterwards.

### The bound (SLA)

With the settings above, for a host that **can reach a DC**:

| What | Bound | Measured after the change |
|---|---|---|
| A **new session** (SSH, console) | reflects AD **at that login**; if the same user logged in to the host less than `pam_id_timeout` (5 s) before, by the next login after those 5 s | lab: 0.3–0.7 s, 88 trials on Rocky 9 and Debian 13, with and without an open session; pilot (Rocky 9 SSSD 2.9.9, Ubuntu 20.04 SSSD 2.2.3): **0–1 s in all 80 trials** (10 add + 10 remove per host, idle and with an open session), against 6–302 s before |
| Lookups without a login (`id user`, sudo's group check, `ls -l`) | ≤ `sssd_revocation_window` (300 s) | lab (window 60 s): B06 |
| Change made **through adctl** | on every reachable DC before adctl answers (it runs `samba-tool drs replicate` to each DC and reports the result per DC) | smoke test: dc2 has the change when the request returns |
| Change made with other tools | + AD replication: normally ≤ 6 s, worst case the 5-minute schedule, unbounded while a DC is unreachable or replication is broken | 0.5–5.4 s (80 changes) |
| A session that is **already open** | keeps the groups it started with until it ends | by design (kernel credentials) |
| A host that reaches **no** DC | not until it reconnects; cached password logins for `offline_credentials_expiration` (1 day) | B08 |

So the promise is: **new sessions follow a revocation immediately; nothing a
host has cached is older than `sssd_revocation_window`; open sessions and
offline hosts are not covered.** For those two, and to not wait for the
window at all, use **Revoke now** in adctl (Users → Revoke now): it
replicates to every DC, runs `sss_cache -u <user>` (and `-g <group>`) on every
Linux host through the inventory's connection, and optionally ends the user's
sessions (`loginctl terminate-user`, then `pkill`); it reports each host and
fails visibly when one is unreachable. By hand on one host:
`sss_cache -u <user>` and `loginctl terminate-user <user>`.

The cost of the shorter caches: each host asks a DC once per login for the
user's groups (one LDAP search) and refreshes its cached entries about every
two minutes instead of every four.

Measurement scripts and raw logs: `tests/revocation-measure.sh` (lab),
`tests/vm-pilot/revoke_measure.sh` (pilot), `tests/results/*revocation*`,
summary in `tests/results/vm-pilot-2026-12-04-revocation-winrm-suse.md`.

<a name="failover"></a>
### DC failover

A login right after SSSD (re)starts while one DC is down took about 30 s on
Rocky 9 and once failed with `pam_sss … 4 (System error)` (test C03).
Investigated in the lab with debug logs:

- SSSD resolved the dead DC, failed to connect, then lost another 3 s on an
  AAAA lookup for it.
- Its Kerberos helpers (`ldap_child` for the machine ticket, `krb5_child` for
  the user) call libkrb5, which resolves through **glibc**. The DCs are the
  name servers, the dead one is listed first, and glibc waits 5 s per attempt.
  A plain `kinit -k` took **34 s** in that state. SSSD kills a helper after
  6–8 s (`Communication with KDC timed out`), marks the **working** DC as
  failed and goes offline; a login in that window gets `System error` or runs
  on cached credentials.

Settings now installed by `sssd_client`:

| Setting | Value | Purpose |
|---|---|---|
| `ad_server` | every DC by name, then `_srv_` | fixed order instead of one DNS answer. `sssd_ad_servers` in the inventory, or (default) the DCs listed in DNS when the playbook runs (`adcli info`), sorted. Put the DC adctl writes to first. |
| `lookup_family_order` | `ipv4_only` | no AAAA lookups for dead DCs (`sssd_lookup_family_order` for IPv6 sites) |
| `dns_resolver_server_timeout` / `_op_timeout` / `dns_resolver_timeout` | 1000 ms / 3 s / 6 s | one dead name server costs 1 s inside SSSD |
| `ldap_network_timeout` | 3 s | TCP connect to a dead DC |
| `krb5_auth_timeout` | 15 s | a slow Kerberos helper is a slow login, not a failed one |
| `RES_OPTIONS=timeout:1 attempts:2` for `sssd.service` (systemd drop-in `10-ad-resolver.conf`) | | the glibc resolver **of SSSD's processes only** waits 1 s per attempt. `/etc/resolv.conf` is not touched. `sssd_resolver_options: ""` removes the drop-in. |

Measured (`tests/failover-measure.sh`: stop one DC, empty the cache, restart
SSSD on both clients, log in at once; 10 iterations, 20 logins each):

| | DC1 down, Rocky 9 | DC1 down, Debian 13 | DC2 down | Failed logins |
|---|---|---|---|---|
| before | 29.8–31.8 s | 0.3–0.4 s | 0.3–6.5 s | 0 of 20 |
| after | **4.9–5.2 s** | 0.3–0.4 s | 0.3–3.7 s | 0 of 20 |

Pilot (real VMs, `samba-dc` stopped on adpilot-dc1, SSSD restarted on the
client, login at once): 3 iterations, **6 of 6 logins succeeded**, Rocky 9 4.7–5.0 s, Ubuntu 20.04 0.2–6.7 s (`tests/results/vm-pilot-failover-after-20261204.log`).

Not changed, and still slow while the first name server is down: everything
else on the host that resolves names through glibc, including the SSH
*client* that looks up the server's name (about 5 s per lookup with the
default `resolv.conf` options). That is host DNS configuration; the roles do
not touch it. `options timeout:1 attempts:2 rotate` in `resolv.conf` is the
usual remedy.

### Disabled accounts and offline hosts

**Disabled accounts**, measured in test B08:
- Online: denied immediately (Kerberos rejects the account), with the configured
  terminal message over keyboard-interactive SSH ([below](#login-messages)).
- **Offline** (DCs unreachable): a disabled user who logged in successfully
  before **can still log in with cached credentials**, until the client
  reconnects or `offline_credentials_expiration` (1 day) passes. Users who were
  never authorized stay denied offline.
- After reconnection: denied.

This is SSSD's design limitation, not a bug: an offline client can't learn about
a revocation. For high-risk accounts, set `cache_credentials = false` on
sensitive host groups (no offline logins) or shorten `offline_credentials_expiration`.

**Break-glass** keeps working with every DC offline (verified in B08).

<a name="login-messages"></a>
## Login messages for disabled and expired accounts

Decision: a disabled AD user who tries to log in over SSH sees a configurable
message (default *"Your account is disabled. Contact IT."*). The text lives in
one place, `group_vars/all/login_messages.yml` (see
[authorization-model.md](authorization-model.md#login-messages-what-a-refused-user-sees));
the `sssd_client` role derives everything else. Verified on Rocky 9 (SSSD 2.9.9,
OpenSSH 9.9) and Debian 13 (SSSD 2.10.1, OpenSSH 10.0); test B11.

### How it works (and why SSSD alone cannot do it)

| Piece | Where | Does what |
|---|---|---|
| `pam_account_expired_message` | `sssd.conf [pam]` | SSSD prints it (prefixed *"Permission denied. Server message: "*) when the KDC answers `KDC_ERR_NAME_EXP` — AD `accountExpires` in the past. |
| `pam_account_locked_message` | `sssd.conf [pam]` | Set for completeness, but **SSSD never emits it for AD accounts**: in SSSD 2.9/2.10 `pd->account_locked` is only set by the LDAP-bind auth provider (`ldap_auth.c`, ppolicy lockout). The Kerberos path maps a disabled account (`KDC_ERR_CLIENT_REVOKED`) to a bare `PAM_PERM_DENIED` (`krb5_auth.c`). Measured: no text, on both distros. |
| `pam_echo` step | PAM auth stack, right after `pam_sss` | Prints `/etc/security/ad-account-disabled.txt` only when `pam_sss` returned `PAM_PERM_DENIED`, which in the auth phase means exactly "KDC revoked the client" (disabled **or locked-out** AD account). Every other result jumps over it to `pam_deny` as before, so the login decision is unchanged. |
| `40-ad-login-messages.conf` | `/etc/ssh/sshd_config.d/` | `KbdInteractiveAuthentication yes` + `UsePAM yes`. PAM text reaches the SSH client **only** over keyboard-interactive; with the `password` method sshd keeps it for a successful login's banner, so a refused user never sees it. Both distros include the directory before the main file and sshd keeps the first value, so the file sorts before `50-redhat.conf` (`ChallengeResponseAuthentication no`). Validated with `sshd -t -f` before install and `sshd -t` on the whole configuration; reloaded by a handler. Password and public-key authentication are untouched. |

The PAM stacks are changed through each distribution's own mechanism, never
by editing generated files:

- **RHEL**: an authselect **custom profile** `custom/ad-sssd`, created from
  `sssd` (meta/dconf symlinked, PAM files copied) and patched in
  `password-auth` and `system-auth`:
  ```
  auth  [default=2 ignore=ignore success=ok]                              pam_usertype.so isregular
  auth  [success=done new_authtok_reqd=done perm_denied=ok default=1]     pam_sss.so forward_pass
  auth  [default=ignore]                                                  pam_echo.so file=/etc/security/ad-account-disabled.txt
  auth  required                                                          pam_deny.so
  ```
  `sudoers: files` moves into the profile's `nsswitch.conf`, so `authselect check`
  passes (the role runs it). Trade-off: a copied profile does not follow future
  changes of the stock `sssd` profile; compare after `authselect`/`sssd` upgrades.
- **Debian**: a pam-auth-update profile `/usr/share/pam-configs/ad-sss`
  (copy of `sss` with the extra line, `Conflicts: sss`), enabled with
  `pam-auth-update --disable sss --enable ad-sss`:
  ```
  auth  [success=2 perm_denied=ok default=1]  pam_sss.so use_first_pass
  auth  [default=ignore]                      pam_echo.so file=/etc/security/ad-account-disabled.txt
  auth  requisite                             pam_deny.so
  ```
- **NixOS**: the module adds the same `pam_echo` step and sshd setting through
  `security.pam.services.sshd.rules` / `services.openssh.settings`
  ([nixos-client.md](nixos-client.md)); verified on the booted pilot.
- SUSE (`pam-config`): not implemented; the sshd drop-in and `sssd.conf`
  options apply, the `pam_echo` step does not.

Escaping: each message must be one line of 1–200 printable characters (asserted;
`sssd.conf` is an INI file, `pam_echo` prints the file verbatim). `%` is doubled
for `pam_echo`. Nothing else is escaped — invalid text fails the play.

### Measured terminal output (keyboard-interactive, default client LogLevel)

Identical on Rocky 9 and Debian 13 except for the method list in the last line.

| Case | Terminal |
|---|---|
| (a) disabled user, **correct** password | `Your account is disabled. Contact IT.` then `Permission denied (publickey,…,password,keyboard-interactive).` |
| (b) disabled user, **wrong** password | **same as (a)** — the message is shown |
| (b′) enabled user, wrong password | `Permission denied (…)` only |
| (c) nonexistent user | `Permission denied (…)` only |
| (d) enabled user not in a login group (erin) | `Permission denied (…)` only — denied in the PAM account phase (`simple_allow_groups`), no state text |
| (f) `accountExpires` in the past, correct password | `Permission denied. Server message: Your account has expired. Contact IT.` then `Permission denied (…)` |
| (e) offline (DCs paused), disabled user with cached credentials | `Authenticated with cached credentials, your cached password will expire at: …` then **login succeeds** — unchanged B08 behaviour; wrong password offline: plain denial; after reconnect the disabled text appears |

Server side, `pam_sss(sshd:auth): received for user dave: 6 (Permission denied)`
for (a)/(b), `7 (Authentication failure)` for (b′), `13 (User account has expired)`
for (f). The OpenSSH **client** prints keyboard-interactive instructions only at
`LogLevel INFO` or higher: `ssh -q` / `LogLevel ERROR` hide the message (that is
why the test helper `ssh_kbd` is not quiet).

### Enumeration trade-off — (b) leaks, and what that means

Samba's KDC (Heimdal) checks the account flags **before** pre-authentication, so
a disabled account is reported as revoked whatever the password. SSSD then
returns `PAM_PERM_DENIED` and the message is printed. **Anyone who can reach
sshd and knows a user name learns whether that account is disabled, without the
password.** Measured on both distros.

Put in perspective, this reveals nothing the KDC does not already give away:
from any client, `kinit dave` (disabled) prints *"Client's credentials have been
revoked"* **before asking for a password**, while an enabled account prompts and
then says *"Password incorrect"*. Kerberos port 88 is reachable from the same
networks as SSH. The SSH text therefore adds convenience for the legitimate
user, not a new oracle for an attacker on the LAN/VPN.

Mitigation, if the specific wording is still unwanted:
`login_messages.reveal_before_password: false` installs the generic
`login_messages.refused` text (default *"Login refused. Contact IT."*) in both
the `pam_echo` file and `pam_account_locked_message`. Verified: with it, (a) and
(b) print *"Login refused. Contact IT."*. The **presence** of a text still
differs from the wrong-password case; only the wording is generic. Default is
`true`, the user's decision.

Also shown, by design: a **locked-out** AD account (`lockoutThreshold`, default
0 = off) is also `CLIENT_REVOKED` and gets the "disabled" text.

Lab note: `adposix` writes to dc1; a client whose SSSD is bound to dc2 sees a
disable/enable only after DRS replication (seconds). B11 waits for dc2 before
testing (`wait_uac`). Two unrelated-looking results during development (an
enabled user shown as disabled, a disabled user logging in) were this lag.

<a name="sudo-on-suse"></a>
## sudo on openSUSE/SLES

openSUSE's stock `/etc/sudoers` has `Defaults targetpw` (sudo asks for the
**root** password) and `ALL ALL=(ALL) ALL` (anyone may run anything with it).
Measured on Leap 15.6 before the fix: a member of `linux-admins-production`
got `sudo: a password is required` with her own password, and `sudo -S` with
the AD password ended in `PAM authentication error`, because sudo was
authenticating root. The `access_policy` role comments both lines out on the
SUSE family (`visudo -cf` validated), so the group rules work with the user's
own password and no rule outside the policy remains. root's own line and the
break-glass drop-in stay.

<a name="re-joining"></a>
## Re-joining a host

The role joins only when the keytab has no principal for the host. If a keytab
exists but `adcli testjoin` fails, the role **stops** instead of re-joining, so a
transient DC outage never rotates machine passwords.

To deliberately re-join:
1. Check DC reachability.
2. Remove the computer account (`samba-tool computer delete HOST`).
3. **Remove the host's DNS node** (it is owned by the old computer SID; otherwise
   SSSD's secure update gets `REFUSED`, as seen in the lab). Use
   `samba-tool dns delete <dc> ad.example.com <host> A <ip>`, or for a
   tombstoned node `ldbdel --show-deleted 'DC=<host>,DC=ad.example.com,CN=MicrosoftDNS,DC=DomainDnsZones,...'`.
4. `rm /etc/krb5.keytab` on the host, then re-run the playbook.

## Security baselines

- `sssd.conf` is root-only (0600 RHEL; 0640 root:root on Debian, whose
  `sssd.service` forces `g+r` on every start). The keytab is 0600 root.
- **SELinux/AppArmor stay enforcing.** Nothing in the roles disables or
  relaxes them. ⚠ The lab clients are containers, so SELinux enforcement on
  clients isn't covered yet. Repeat B02–B05 on an enforcing RHEL VM during the
  pilot (`ausearch -m avc -ts recent` must be empty).
- Directory tasks are non-recursive. Changing ownership of existing data
  needs a reviewed migration map ([migration-runbook.md](migration-runbook.md)).

## NixOS

Import `nixos/samba-ad-client.nix` and set `services.sambaAdClient`. It uses
native options (`services.sssd`, `security.krb5`, `security.pam`,
`security.sudo.extraRules`, `systemd.services` + `systemd-tmpfiles`) and the
same exported policy JSON. FHS sudo command paths are rewritten to
`/run/current-system/sw/bin/`. **Booted and tested** on NixOS 25.11
(`adnix-client`, joined to the pilot domain next to the Rocky/Ubuntu clients:
identical `id` output, login/deny/disabled-message, sudo, ACL inheritance,
break-glass with SSSD stopped, idempotent rebuild, reboot). Details, options
and the pitfalls fixed in the module: [nixos-client.md](nixos-client.md).
