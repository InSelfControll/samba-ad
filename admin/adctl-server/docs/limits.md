# Limits and known issues

Things that behave differently from what a first look suggests. Each entry
says what was measured, why it happens and what to do about it.

## Offline hosts keep cached credentials

A host that cannot reach any domain controller falls back to SSSD's credential
cache. Measured (test B08):

- A **disabled** user who logged in successfully before **can still log in
  with cached credentials while the host is offline**, until the host
  reconnects or `offline_credentials_expiration` (one day by default) passes.
  After reconnection the account is refused and the disabled text is shown.
- Users who were never authorised stay refused offline.
- A wrong password offline is a plain denial.

This is how SSSD is designed: an offline client cannot learn about a
revocation. For sensitive host groups set `cache_credentials = false` (no
offline logins at all) or shorten `offline_credentials_expiration`. The local
break-glass account keeps working with every DC down.

## SSSD propagation timing

Membership changes are designed to reach **new** sessions within
`entry_cache_timeout` (300 s in production, 60 s in the lab). Measurements in
the lab **varied**: a removal became effective after 0 s, 6 s and 109 s in
three runs. In one unexplained case a membership that had been **re-added**
showed up in `id user` but not in new SSH sessions for more than ten minutes,
until SSSD was restarted; it did not reproduce on a deliberate retry.

Treat the cache window as "minutes, usually less", not as a guarantee, and
measure both directions on your pilot hosts before you promise a revocation
time. **Existing sessions keep the supplementary groups they logged in with**
until logout. To cut access immediately: remove the membership, then on the
host `sss_cache -u <user>` and `loginctl terminate-user <user>`.

A host bound to the second DC sees a change made on the first only after
replication, normally seconds. Two confusing results during development (an
enabled user shown as disabled, a disabled user logging in) were this lag.

## Failover right after an SSSD restart

With the primary DC stopped, a login attempted in the **first seconds after
SSSD (re)starts** on a host failed once with `pam_sss … 4 (System error)`
while SSSD had not yet failed over to the second DC; sshd then aborted the
connection. Logins a few seconds later, and two immediate re-runs of the same
test, passed. Known issue: do not schedule SSSD restarts during a DC outage,
and when you see a single `System error` right after a restart, retry before
you investigate. Listing both DCs explicitly in `ad_server` and tuning
`dns_resolver_timeout` / `ldap_network_timeout` are the candidates to test on
the pilot.

## Windows: joined by adctl, governed by Group Policy

adctl pre-stages Windows computer accounts and provides the join script (see
[Add a Windows machine](/help/windows)), and shows whether a machine has
joined. Everything after the join is Windows administration: RSAT, Group
Policy, RDP. The Linux access policy is never applied to Windows (SSSD
enforces it; Windows has no SSSD), and GPOs are not evaluated on the Linux
hosts (`ad_gpo_access_control = disabled` with the `simple` access provider),
so the two worlds cannot override each other. Windows machines are not in the
Ansible inventory. A remote mode (running the join over WinRM) is not
implemented. macOS is not covered at all.

## Backups need the private key off-host

The Backups page can generate and import keys, configure the off-host copy
and the schedule, run and verify backups — but a **restore test** needs the
private key, which by design is not on the DC host, so it stays a manual,
scheduled procedure (`samba-dc-restore-test`, see [Backups and
restore](/help/backups#test-a-restore)).

## The lab domain limitation

In the lab the domain controllers live on an internal container network and
`ad.example.com` resolves only there. A machine that is *only* on the LAN
cannot join the lab domain: its SRV preflight check fails, by design, and the
onboarding stops at step 2. The SSH flow was verified end to end against a
container attached to both networks. For a real pilot the DCs need LAN
addresses and the LAN DNS must delegate the AD zone to them.

## Smaller things to know

- **Sessions are lost on restart** of the service; everyone logs in again.
- **Policy edits are YAML round trips.** The header comment block and the
  file mode are kept; inline comments inside the YAML body are not.
- **One job per lane.** A second preview/apply/join while one runs is refused
  with `409`, not queued.
- **openSUSE/SLES** support in the join role (`zypper`, `pam-config`) is
  written but untested; the login-message PAM step is not implemented there
  or on NixOS.
- **SELinux on real clients** is not covered by the container lab; repeat the
  access tests on an enforcing host during the pilot.
- **Group names are case-sensitive and short:** lower case, letters, digits,
  `_ . -`, 32 characters at most, like everything else that becomes a Unix
  name.
