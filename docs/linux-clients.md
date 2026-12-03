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

Tested on Rocky Linux 9 (SSSD 2.9) and Debian 13 (SSSD 2.10). A second run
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

| Setting | Production default | Effect |
|---|---|---|
| `entry_cache_timeout` | 300 s | max age of cached user/group data before an online refresh |
| `refresh_expired_interval` | 225 s | background refresh |
| `cache_credentials` | true | allows offline password logins |
| `offline_credentials_expiration` | 1 day | how long after the last **online** login cached passwords still work |
| `offline_failed_login_attempts` / `_delay` | 3 / 5 min | brute-force limit while offline |
| `krb5_store_password_if_offline` | false | don't keep plaintext passwords for later kinit |

**Membership removal** (AD) is designed to take effect for **new sessions**
within `entry_cache_timeout` (≤ 5 min in production). SSSD also refreshes group
membership during login while online. Lab measurements with a 60 s timeout
**varied**: 0 s, 6 s and 109 s for removal (109 s exceeds the 90 s test
threshold). In one unexplained case a **re-added** membership showed in
`id carol` but **not** in new SSH sessions for over 10 minutes, until SSSD was
restarted. It did not reproduce on a deliberate retry (re-grant visible
immediately). ⚠ **Open issue:** measure both directions on the pilot hosts
before you set a revocation SLA. Suspects: SSSD's memory cache vs.
PAC-based initgroups at login. **Existing sessions keep the supplementary groups they logged in with**
until logout. To cut access immediately: remove membership, then on the host
`sss_cache -u <user>` and `loginctl terminate-user <user>`.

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
- SUSE (`pam-config`) and NixOS: not implemented; the sshd drop-in and
  `sssd.conf` options apply, the `pam_echo` step does not.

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
`security.sudo.extraRules`, `systemd.tmpfiles`) and the same exported policy
JSON. FHS sudo command paths are rewritten to `/run/current-system/sw/bin/`.
Evaluated against nixpkgs 25.11 (`nixos/test/eval.nix`; the system derivation
instantiates). Not booted.
