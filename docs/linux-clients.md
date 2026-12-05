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
(SSSD 2.2), Ubuntu 24.04 (SSSD 2.9.4, OpenSSH 9.6), Ubuntu 26.04 (SSSD 2.12,
OpenSSH 10.2) and openSUSE Leap 15.6 (SSSD 2.10, `pam-config`, AppArmor
enforcing). A second run produces `changed=0` (test B09).

## Login access policy: decision

**SSSD `access_provider = ad` + `ad_access_filter`** rendered from
`access_policy` (the login groups' DNs, nested membership), since 2026-12-04;
`access_provider = simple` + `simple_allow_groups` stays available as a
fallback (`sssd_access_provider: simple`). Details, measurements and the
reasons: [Access provider](#access-provider) below. Rejected either way:
`sshd AllowGroups` / `pam_access`, a second mechanism doing the same job,
which the brief rules out.

Unauthorized users are rejected in the PAM account phase. Test B02 checks 9
user/host combinations across production and staging; B13 (account state for
key logins) and B14 (nested groups) cover what the `ad` provider adds.

<a name="access-provider"></a>
## Access provider: why `ad`, how the DNs are resolved, OU moves, offline

### Why `simple` was not enough

With `access_provider = simple` only group *names* are checked. The account
**state** (disabled, expired) was enforced by the KDC, i.e. only for
**password** logins. Measured in the lab on client3 (Rocky 9, SSSD 2.9.9)
before the change: `dave` disabled in AD (`userAccountControl` 0x2) still
logged in with an SSH **public key** (`KEYLOGIN-OK`), because a key login never
asks the KDC and `simple` does not look at the account.

With `access_provider = ad` the PAM account phase runs SSSD's AD access check:

| Check | Where it comes from | Effect |
|---|---|---|
| `userAccountControl` ACCOUNTDISABLE | cached user entry, refreshed at each login (`pam_id_timeout` 5 s) | disabled account refused, key or password (`pam_sss(sshd:account): Access denied … 6`) |
| `accountExpires` in the past | same | refused; for password logins SSSD also prints `pam_account_expired_message` |
| `ad_access_filter` | live LDAP search of the user with the filter | member (direct or nested) of a login group → allowed, else refused |
| Windows logon-rights GPOs | **not evaluated** (`ad_gpo_access_control = disabled`) | login authorization stays defined only by `access_policy` `login_groups`; a SYSVOL/GPO processing failure can never deny Linux logins |

Measured (`tests/acceptance.sh` B13/B14, `tests/lab/access-matrix.sh`,
`tests/vm-pilot/access_matrix.sh`; per-client tables in
`tests/results/vm-pilot-2026-12-05-access-provider-ubuntu.md`): on Rocky 9,
Debian 13, Ubuntu 20.04/24.04/26.04, openSUSE Leap 15.6 and NixOS 25.11 a
disabled, expired or unauthorized account is refused for key **and** password
logins, an enabled member of a login group or of a group nested in one is
allowed with both. One bound: SSSD answers a login's account check from the
user entry it refreshed at that user's **previous** lookup if that is younger
than `pam_id_timeout` (5 s); a key login within 5 s of the previous one may
therefore still pass once right after the disable. This is the same 5 s bound
as in the [revocation SLA](#revocation).

Locked-out accounts (`lockoutTime`, `lockoutThreshold` is 0 by default in
Samba): the KDC refuses them (password logins get the "disabled" text), SSSD's
AD access check does not read `lockoutTime`, so a key login of a locked-out but
enabled account is not stopped by it. Not measured (lockout is off in the lab).

Unchanged decisions: `ldap_id_mapping = false` everywhere (`true` would
replace the AD `uidNumber`/`gidNumber` with SID-derived IDs and break file
ownership, `adposix`, the migration map and the NixOS/macOS clients), and
`ad_gpo_access_control = disabled` (above).

### How the filter is built: the host resolves the DNs itself

`ad_access_filter` needs **distinguished names**, not names. They are never
written into the data model: the policy keeps `login_groups` as names, and
every host resolves them when the role runs. `sssd_client` installs
`/usr/local/sbin/ad-access-filter` (`roles/sssd_client/files/ad-access-filter.py`,
Python 3, standard library) and runs it twice: `resolve` **before** `sssd.conf`
is touched (the play fails here if a login group does not exist in AD or is a
distribution list, which has no security SID and could never grant login),
then `write` after `sssd.conf` is installed. The lookup authenticates as the
**machine**: `kinit -k -t /etc/krb5.keytab HOST$` into a private credential
cache, `ldapsearch -Y GSSAPI -N` (`-N`: Debian's libldap otherwise
canonicalises the DC name through reverse DNS and asks the KDC for the wrong
service principal; Red Hat ships `SASL_NOCANON on`) against the DCs of
`ad_server` in order, with `adcli info` as the fallback list. Packages added
per family: `openldap-clients cyrus-sasl-gssapi` (RHEL), `ldap-utils
libsasl2-modules-gssapi-mit` (Debian/Ubuntu), `openldap2-client
cyrus-sasl-gssapi` (SUSE). No password anywhere, nothing secret in any argv.

The result is `/etc/sssd/conf.d/50-ad-access-filter.conf` (same mode and group
as `sssd.conf`), validated with `sssctl config-check -c sssd.conf -s <conf.d
candidate>` where that sssctl can, and written only when its content differs,
so a second run is `changed=0`:

```
# login_groups: linux-login-all linux-login-production
[domain/ad.example.com]
#   linux-login-all = CN=linux-login-all,CN=Users,DC=ad,DC=example,DC=com
#   linux-login-production = CN=linux-login-production,CN=Users,DC=ad,DC=example,DC=com
ad_access_filter = DOM:ad.example.com:(|(memberOf:1.2.840.113556.1.4.1941:=CN=linux-login-all,CN=Users,DC=ad,DC=example,DC=com)(memberOf:1.2.840.113556.1.4.1941:=CN=linux-login-production,CN=Users,DC=ad,DC=example,DC=com))
```

Two things found while building it:

- `1.2.840.113556.1.4.1941` (LDAP_MATCHING_RULE_IN_CHAIN) is evaluated by
  Samba (verified with `ldbsearch` on dc1: `gina`, member only of
  `linux-login-nested`, matches `linux-login-all`), so nesting of any depth is
  one filter clause per login group.
- SSSD reads an optional `DOM:<domain>:` / `FOREST:<forest>:` prefix of
  `ad_access_filter` by cutting at the **first colon**. A bare filter that
  contains the matching-rule OID is therefore rejected as an unknown keyword
  (`Keyword in filter … did not match expected format`) and SSSD **denies
  everyone** (`No filter set. Access is denied`) - fail-closed, measured on
  Debian 13 before the `DOM:` prefix was added. With the prefix the remainder
  is taken verbatim.

Filter values are RFC 4515-escaped (`( ) * \`); DNs that `ldapsearch` returns
base64-encoded are decoded. An empty group list or an empty filter is never
written: with the `ad` provider an empty filter would allow every AD account.

`sssd.conf` itself only says `access_provider = ad` (and names the groups in a
comment); without the snippet `ad_access_filter` would be unset. SSSD with the
`ad` provider and no filter allows every account that is enabled and not
expired, so the role never leaves that state: `resolve` fails before
`sssd.conf` changes, and the snippet is written in the same play.

### OU moves and renames: the DN changes

Moving a login group to another OU, renaming it, or moving/renaming its OU
gives it a new DN; the hosts' filters then name an object that no longer
exists and the group's members are **refused** (never let in) until the filter
follows. Three mechanisms close that window:

1. **adctl re-applies at once.** When adctl moves a group that is a login
   group (Organization page, bulk move, team removal) or renames/re-parents an
   OU that contains one, it starts a `Policy re-apply on <hosts> (login group
   DN changed: <group>)` job limited to the hosts whose effective policy lists
   the group, and says so in the answer (`policy re-apply job … started for
   client1, client2`). If another Ansible job is running at that moment the
   answer carries a `WARNING` naming the locked-out group and hosts and asks
   for **Policy → Apply**; the audit log records `policy.reapply_after_move`.
   Test: `admin/tests/smoke.sh` moves `linux-login-production` to another OU
   and back: both moves start a job, the job succeeds, client2's filter holds
   the new DN, `alice` logs in to client2 in between, client3 (staging, does
   not list the group) is untouched.
2. **Every role run re-resolves.** Nothing is cached in the inventory; a
   `Policy → Apply` or any playbook run fixes a stale DN.
3. **`ad-access-filter.timer` on each host** (`sssd_access_filter_refresh`,
   default `1h`; `""` disables) runs `ad-access-filter refresh`: it
   re-resolves the groups recorded in the snippet header and, only when a DN
   changed, rewrites the snippet and `systemctl try-restart sssd`. The window
   for a move made with RSAT/`samba-tool` is therefore at most the refresh
   interval (plus the 2 min randomised delay). A lookup failure keeps the
   current file (`--keep-on-failure`): stale DNs deny, they never allow.

### Failover (C03) re-measured with the `ad` provider

`tests/failover-measure.sh` (one DC stopped, SSSD restarted with an emptied
cache, immediate login; 10 iterations, 20 logins) after the switch: first run
**19 of 20 OK**, 4.9–6.5 s on Rocky 9 with DC1 down, 0.3–0.8 s otherwise, one
login failed after 29.5 s; second run (SSSD `debug_level = 7` on client1)
**20 of 20 OK**, 0.3–5.7 s except one 19.7 s login; the acceptance C03 then
failed on every run. The first reading of the debug log ("the restarted DC is
not yet serving LDAP/DNS") was wrong: the DC was serving, the **client could
not reach it at layer 2** because the restarted container had a new MAC
address and the client's ARP entry still held the old one. Root cause, fix
and measurements: [a restarted DC had a new MAC](#dc-mac). Not an
access-provider effect: the same sequence failed identically with
`access_provider = simple` once the ARP state was reproduced.

### Offline behaviour (DCs unreachable)

With the `ad` provider SSSD evaluates the filter **online** at every login and
stores the verdict in the user's cache entry; offline it uses that stored
verdict (a user who was allowed before stays allowed, one who was never
allowed stays denied) and the cached `userAccountControl`/`accountExpires`.
So offline behaviour is the same as with `simple` (test B08): a user disabled
*after* his last successful login still logs in with cached credentials until
the host reconnects or `offline_credentials_expiration` passes; a user who was
disabled and *then* looked up online (a refused login attempt) has the disabled
bit in the cache and is refused offline as well. Users who were never
authorized stay denied; break-glass is unaffected. B08 expectations are
unchanged.

### Break-glass and local users

`pam_localuser` (RHEL profile, Debian `ad-sss` profile, NixOS
`local-users-skip-sss`) lets `/etc/passwd` accounts skip `pam_sss` in the
account phase, and SSSD's `filter_users` hides them from the domain, so the
access provider never sees them. Verified with SSSD stopped (B08, NixOS
`verify.sh breakglass`).

### Fallback: `sssd_access_provider: simple`

Set it in the inventory's `group_vars/all` to get the previous rendering
(`simple_allow_groups`, names, no DN resolution, no snippet, no timer; the role
removes the snippet and the timer). adctl shows the provider in use on the
Policy and Group permissions pages and skips the automatic re-apply with it.
Known cost: disabled accounts are only refused for password logins. NixOS:
`services.sambaAdClient.accessProvider = "simple"`. macOS (`dsconfigad`): not
applicable; the Directory Utility enforces its own `allowed admin groups` and
account state, see [macos-clients.md](macos-clients.md).

<a name="gpo"></a>
### SSSD and AD GPO access control

SSSD evaluates Windows logon-rights GPOs (*Allow log on locally*, *Deny log on
through RDS*, …) **only** with `access_provider = ad`, where the default is
`ad_gpo_access_control = enforcing`. The template sets
`ad_gpo_access_control = disabled` explicitly with either provider: Windows
logon-right GPOs must not govern Linux (login authorization has one source,
`access_policy` `login_groups`), and `enforcing` would deny every login
whenever SYSVOL/GPO processing fails. Windows GPO administration stays separate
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
so SELinux labels are correct. On Debian/Ubuntu it's `pam_mkhomedir` through
the role's own pam-auth-update profile `ad-mkhomedir` (`umask=0077`; the stock
profile follows `login.defs`, which gave 0755 on Ubuntu 20.04 and 0750 on
24.04/26.04), on SUSE `pam-config --mkhomedir-umask=0077`.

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

<a name="dc-mac"></a>
#### A restarted DC container had a new MAC address (C03, fixed)

After the measurements above, C03 failed on **every** run, always in its
second phase: dc1 had been stopped and started again a minute earlier, now
dc2 is stopped, SSSD on client1 is restarted with an empty cache and `alice`
logs in at once: `Connection reset by peer` after ~16 s. Short manual
sequences (stop dc2, restart SSSD, log in) never reproduced it. Found with
`debug_level = 9` on client1 and the ARP table (`/proc/net/arp`) sampled at
every step:

1. **Every start of a DC container gave it a new, random MAC** (`podman
   start` of the lab's dc1: `2a:c5:2b:03:7c:f1` → `8a:7d:41:cf:82:66`; the
   Quadlet recreates the container, so the same on every `systemctl restart
   samba-dc`). Nothing announced the change: a container cannot send a
   gratuitous ARP (`NET_RAW` is dropped), and Linux does not send one when an
   interface comes up.
2. client1 kept its ARP entry for `10.89.250.10` with the **old** MAC. An entry
   the kernel still considers *reachable* (it had just been confirmed by dc1's
   last DNS answer before dc1 was stopped) is used as is, without probing,
   for 15–45 s; only then does it go stale, wait 5 s, send 3 unicast probes
   to the old MAC (3 s) and finally broadcast. Measured: DNS queries to the
   restarted dc1 went unanswered for 5–15 s, then the entry flipped to the
   new MAC and the DC answered at once.
3. SSSD, restarted inside that window, resolved `dc1.ad.example.com` through
   the name servers dc1 (black hole) and dc2 (stopped):
   `Failed to resolve server 'dc1.ad.example.com': Timeout while contacting
   DNS servers` → dc1 marked `not working` (the failover retry timeout is
   30 s); dc2 then resolved (dc1 was reachable again by then) but its LDAP
   connect timed out → `No available servers for service 'AD'` →
   `Failed to connect, going offline`.
4. In offline mode SSSD still runs `krb5_child` for a password login, and
   `krb5_child` found the KDC on its own (dc1 was reachable again) and got a
   TGT - but it validates the TGT against the host keytab (`krb5_validate`
   is on for the AD provider), and **offline** `krb5_child` does not copy
   `/etc/krb5.keytab` into memory before it drops privileges, so as `alice`
   it hit `validate_tgt: error reading keytab [/etc/krb5.keytab]` →
   `[13][Permission denied]` → `pam_sss(sshd:auth): 4 (System error)`. sshd's
   second method (keyboard-interactive) authenticated once SSSD was online
   again, then `fatal: PAM: pam_setcred(): Failure setting user credentials`
   closed the connection. (Online, the same helper reads
   `MEMORY:/etc/krb5.keytab` and succeeds.)

Why only the second phase, and why not by hand: the client's ARP entry for the
restarted DC must still be *reachable* when the other DC goes down. The test
sequence (dc1 stopped ~15 s, started, dc2 stopped a few seconds later) lands in
that window; a manual sequence with longer gaps does not. With the entry primed
(one DNS query answered by dc1 right before dc1 is stopped) it reproduced 3 of
3 times (14.7 s, empty reply) - also with `access_provider = simple` (13.6 s),
so the access provider was never the factor; the earlier 20/20 was luck with
the ARP state.

**Fix: the DC container has a fixed MAC address.** `podman/quadlet/samba-dc.container.j2`
sets `PodmanArgs=--mac-address=<dc_mac_address>`; `roles/samba_dc_podman`
derives `dc_mac_address` from the DC IP as `02:00` + the IPv4 address in hex
(`10.0.11.3` → `02:00:0a:00:0b:03`; override it in the inventory only with
another locally administered, unique address), `adctl install` renders the
same (`admin/adctl/src/render.rs`, golden fixtures), the lab's `dc_run` and
`render-quadlet.yml` use the same derivation, and the Kubernetes
NetworkAttachmentDefinitions already pinned the MAC with this convention for
the same reason. Existing Podman DCs: re-run the role or `adctl install`
(the unit changes, the DC is restarted once) - the container keeps the pinned
MAC from then on, so later restarts need no ARP convergence anywhere on the
LAN (Windows clients and the other DC included).

Verified in the lab after the fix: the primed sequence passes (phase 2 login
0.4 s), `tests/acceptance.sh only t_dc_failover` **10 of 10 runs passed** (40 logins,
0.3–5.0 s), `tests/acceptance.sh all` **28 passed, 0 failed, 1 not run** (W01;
`tests/results/20261205T073423Z-all.md`), the lab playbook twice with
`changed=0`, B13/B14 pass. Pilot (real VMs, `adctl install` re-run on both
DCs): 12 of 12 logins OK on adpilot-rocky and adpilot-u26 with dc1 down, dc2
down and in the exact C03 sequence (`tests/results/lab-c03-dc-mac-20261205.md`).
The SSSD settings above are unchanged; nothing on the
client can work around a layer-2 black hole.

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
The `ad` access provider does not change any of this
([offline behaviour](#access-provider)).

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
| (d) enabled user not in a login group (erin) | `Permission denied (…)` only — denied in the PAM account phase (`ad_access_filter`; `simple_allow_groups` with the simple provider), no state text |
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

<a name="ubuntu-24-26"></a>
## Ubuntu 24.04 and 26.04

Both were onboarded through adctl's SSH onboarding flow into the pilot domain
(`tests/results/vm-pilot-2026-12-05-access-provider-ubuntu.md`). What the newer
images needed from the roles:

| Found on | What | Fix |
|---|---|---|
| Ubuntu 24.04 (and 26.04's `render` group) | uid/gid **990**, the break-glass default, is taken by `fwupd-refresh` | `local_breakglass` checks who holds `breakglass_uid`; if another account does, the user is created with a free system uid instead of failing the play (`id breakglass` → 999 on both) |
| Debian 13, Ubuntu 24.04, 26.04 | SSSD ships socket-activated responders (`sssd-nss.socket`, `sssd-pam.socket`, `sssd-pam-priv.socket`, `sssd-pac.socket`); with `services = nss, pam` in `sssd.conf` the monitor binds the sockets itself and the socket units **fail at boot** (`Failed to listen on sssd-nss.socket`), leaving the system degraded | `sssd_client` disables those socket units (and `reset-failed`s them) wherever they exist; the responders stay explicit in `services` on every distribution |
| Ubuntu 26.04 | 103 AppArmor profiles enforcing incl. coreutils' `who`; `who` is **denied** `/etc/passwd` and `/etc/nsswitch.conf` at every SSH login (profile `who`, Ubuntu's own profile, 4 denials per login) | not caused by the roles (nothing of sssd/sshd/pam/sudo is denied; Ubuntu 24.04 has 0 denials); documented, nothing changed |
| Ubuntu 24.04 (OpenSSH 9.6), 26.04 (OpenSSH 10.2) | `pam-auth-update` profile `ad-sss`, `/etc/ssh/sshd_config.d/*.conf` include, `KbdInteractiveAuthentication` | unchanged: both work as on Debian 13 (`sshd -T` shows `kbdinteractiveauthentication yes`, `common-auth` has the `pam_echo` step) |
| OpenSSH ≥ 9.8 (Debian 13, Rocky 9.9, Ubuntu 26.04, NixOS) | `PerSourcePenalties` (default on): three refused logins from one source in a row make sshd **drop the next connections** from that source for a while (`Connection closed/reset by peer`) | affects the tests, not the roles: the lab clients get a lab-only `PerSourcePenalties no` drop-in (`tests/lab/Containerfile.*`), the pilot matrix pauses 16 s after each refused login |
| Ubuntu 20.04, 24.04, 26.04 | `pam_mkhomedir` without `umask=` follows the distribution's `HOME_MODE`/`UMASK`: homes created at first login were **0755** on 20.04 and **0750** on 24.04/26.04 (Debian 13: 0700) | `sssd_client` enables its own pam-auth-update profile `ad-mkhomedir` (`pam_mkhomedir.so umask=0077`, `Conflicts: mkhomedir`) instead of the stock `mkhomedir`, so Debian-family homes are 0700 like RHEL/SUSE. Existing homes keep their mode (the roles never change existing data) |
| Ubuntu 26.04 | Python 3.14, SSSD 2.12, `sssd.conf` 0640 root:sssd (unit `chmod g+r`), packages keep the 24.04 names | nothing to change |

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
