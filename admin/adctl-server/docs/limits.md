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

## How fast a revocation takes effect

Removing a user from a group or disabling the account changes AD at once.
What a Linux server does with it, with the settings the client playbook
installs (all derived from one inventory variable, `sssd_revocation_window`,
300 s by default):

| What | When it follows |
|---|---|
| A **new login** (SSH, console) on a server that reaches a DC | at that login. If the same user logged in to that server less than 5 seconds earlier, up to 5 seconds later (`pam_id_timeout`) |
| Lookups without a login: `id user`, sudo's group check, file listings | within the revocation window (300 s) |
| A **session that is already open** | never by itself: it keeps the groups it started with until it ends |
| A server that reaches **no** DC | not until it reconnects (see above) |

Changes made **through adctl** are pushed to every other DC before adctl
answers; the message says so per DC ("replicated to dc2…"). A change made
with other tools (RSAT, `samba-tool`) reaches the other DCs through normal
replication: seconds as a rule (0.5–5.4 s in 80 measured changes), in the
worst case the 5-minute replication schedule; servers bound to such a DC
follow that much later.

To make a revocation effective everywhere immediately, including open
sessions, use **Users → Revoke now**
([how-to](/help/how-to#revoke-now)).

Before these settings existed the same change took 6–7 s to reach a new
session on an idle server and about **280 s** when the user still had a
session open there, because SSSD answered from what it remembered of the
user's previous login. That is what earlier versions of this page described
as "varied" and "unexplained".

## Failover when a DC is down

A login right after SSSD (re)starts while one DC is down used to take about
30 seconds on RHEL-family servers and failed once with `System error`. The
cause was DNS: the DCs are the name servers, and the Kerberos helpers of SSSD
waited 5 seconds per lookup on the dead one until SSSD gave up on them. The
client playbook now names every DC in `ad_server`, limits the DNS and
connection timeouts and gives SSSD's processes a 1-second resolver timeout.
Measured in the lab: 20 of 20 such logins succeeded, the slowest in 5.2 s.

What remains: other programs on the server (and the SSH **client** that
resolves the server's name) still use the system resolver, where a dead first
name server costs about 5 seconds per lookup. That is the server's DNS
configuration, which the playbook does not change.

## Windows: joined by adctl, governed by Group Policy

adctl pre-stages Windows computer accounts and provides the join script (see
[Add a Windows machine](/help/windows)), and shows whether a machine has
joined. Everything after the join is Windows administration: RSAT, Group
Policy, RDP. The Linux access policy is never applied to Windows (SSSD
enforces it; Windows has no SSSD), and GPOs are not evaluated on the Linux
hosts (`ad_gpo_access_control = disabled`, whichever SSSD access provider is
in use), so the two worlds cannot override each other. Login access on Linux
is decided only by the policy's login groups; Windows logon-right GPOs do not
reach Linux, and a GPO-processing failure can never lock Linux users out. Windows machines are not in the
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

- **Sessions last 30 minutes from your last request** and survive a restart of the service. They are kept on the state volume under a hash of the session id. Logging out, or 30 minutes without any request, ends a session.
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

## Login groups are tracked by DN on the hosts

With `access_provider = ad` every Linux host holds the login groups as **DNs**
(`ad_access_filter`). Moving a login group to another OU, renaming it, or
moving/renaming its OU changes that DN; until the policy is re-applied the
group's members cannot log in to the hosts that list it (they are never let
in by mistake). adctl starts the re-apply itself for moves and OU changes it
performs (the answer and the Jobs page name the job; if another Ansible job is
running at that moment the answer says so and asks for **Policy → Apply**).
Changes made with RSAT or `samba-tool` are picked up by each host's
`ad-access-filter.timer` (every hour by default) or by the next policy apply.
With `access_provider = simple` the hosts hold names and a move changes
nothing. `ldap_id_mapping` stays `false` in both cases: the POSIX IDs always
come from AD's `uidNumber`/`gidNumber`, never from SIDs.
