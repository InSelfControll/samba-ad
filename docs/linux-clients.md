# Linux clients

Playbook `ansible/playbooks/linux-clients.yml` runs, in order:

1. **`local_breakglass`**: local emergency admin (password hash + SSH keys
   from vault, local sudoers file). It runs first so a broken SSSD/PAM change
   can't lock you out.
2. **`ad_client_join`**: packages, `krb5.conf`, `adcli join` with the delegated
   `svc-linux-join` account (password on stdin, `no_log`), keytab `0600 root`.
3. **`sssd_client`**: `sssd.conf` validated with `sssctl config-check` before it
   is installed, PAM/NSS (RHEL: `authselect sssd with-mkhomedir` + `oddjobd`;
   Debian: `pam-auth-update --enable sss mkhomedir`), `sudoers: files`.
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
- Online: denied immediately (Kerberos rejects the account).
- **Offline** (DCs unreachable): a disabled user who logged in successfully
  before **can still log in with cached credentials**, until the client
  reconnects or `offline_credentials_expiration` (1 day) passes. Users who were
  never authorized stay denied offline.
- After reconnection: denied.

This is SSSD's design limitation, not a bug: an offline client can't learn about
a revocation. For high-risk accounts, set `cache_credentials = false` on
sensitive host groups (no offline logins) or shorten `offline_credentials_expiration`.

**Break-glass** keeps working with every DC offline (verified in B08).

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
