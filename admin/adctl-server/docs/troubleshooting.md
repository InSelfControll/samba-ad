# Troubleshooting

Start with the symptom. Every job keeps its full output on the **Jobs** page;
read it before you change anything.

## A preflight check failed

The onboarding wizard runs three checks **on the target machine** after you
confirm the host key. Each row names the check and the reason it failed.

### DNS SRV lookup of `_ldap._tcp.<domain>`

The machine asked its own DNS for the domain's LDAP SRV records and got no
answer. The host must use a resolver that knows the AD zone: either the domain
controllers themselves or a LAN resolver that delegates the zone to them. Check
on the machine with `dig _ldap._tcp.<domain> SRV` (adctl installs `dig` if
needed). In the lab this check fails for any machine that is not on the
internal DC network, by design ([Limits](/help/limits#the-lab-domain-limitation)).

### Time

The clock offset against the DC host must be under 300 seconds; Kerberos
refuses larger skews. Fix time synchronisation on the machine (`chronyc
sources`, `timedatectl`) or on the DC host, then re-run the onboarding.

### Ports

Each DC from the SRV answer must be reachable on TCP 88 (Kerberos), 389 (LDAP),
445 (SMB) and 464 (password changes). A failed port means a firewall or routing
problem between the machine and that DC. Test with `nc -vz <dc> 88` from the
machine. All DCs are checked; one unreachable DC fails the check.

## Join failed

The join is the streamed playbook job started in step 3. Common causes, in the
order they appear in the output:

- **Package installation fails** (`dnf`/`apt`/`zypper`): the machine has no
  route to its package mirrors. Fix the mirrors or pre-install the packages;
  the lab sets `ad_client_packages_offline: true` because its network has no
  egress.
- **`adcli join` is refused**: the delegated join account's password is wrong
  or expired (`ad_join_password`), or the account lacks rights on the
  computers container. Check the join account on a DC with `kinit svc-linux-join`.
- **"keytab exists but testjoin fails" and the role stops**: the machine was
  joined before. The role never re-joins on its own, so a transient DC outage
  cannot rotate the machine password. See [Re-joining a host](#re-joining-a-host).
- **`sssctl config-check` fails**: the generated `sssd.conf` is invalid for
  this SSSD version; the role does not install it. Read the message in the
  job output.
- **The job ends with `unreachable`**: SSH to the machine broke mid-run
  (address changed, sshd restarted). The Servers page shows the host as
  *unreachable*; fix connectivity and press **Join** on the host's row to run
  the playbook again.

A failed job leaves the inventory entry in place; **Remove** on the Servers page
takes it out again if you want to start over.

### Re-joining a host

1. Make sure the DCs are reachable from the machine.
2. On a DC: `samba-tool computer delete <HOST>`.
3. Remove the host's DNS node (see the next section); it is owned by the old
   computer account.
4. On the machine: `rm /etc/krb5.keytab`.
5. Press **Join** on the Servers page.

## DNS REFUSED after re-creating a computer

Symptom: a re-joined machine logs `REFUSED` for its dynamic DNS update, or the
join job shows `nsupdate`/`sssd` DNS errors although the join itself worked.

Cause: the A record for the host still exists and is owned by the **previous**
computer account's SID. The new account may not overwrite it, so the secure
update is refused.

Fix on a DC:

```
samba-tool dns delete <dc> <domain> <host> A <old-ip> -P
```

For a tombstoned (deleted but not yet expired) node:

```
ldbdel -H /var/lib/samba/private/sam.ldb --show-deleted \
  'DC=<host>,DC=<domain>,CN=MicrosoftDNS,DC=DomainDnsZones,DC=<domain components>'
```

Then re-run the join (or wait for SSSD's next dynamic update).

## A Windows machine does not join

The join script stops with a numbered message. The common causes (DNS not
pointing at a DC, blocked ports, clock offset, a regenerated one-time
password, a computer name that differs from the pre-staged account) are
listed with their WMI codes in [Add a Windows machine →
Troubleshooting](/help/windows#troubleshooting). The script is idempotent: fix
the cause and run it again.

## A backup job fails or cannot be started

**"Backups are not configured"** (the button says *Set up backups*, or
`samba-dc-backup` exits 78): no encryption key. Open [Backups](/help/backups)
and generate a key or paste your public key.

**"not in the keyring"**: `GPG_RECIPIENT` in `backup.env` names a key that is
missing from `GNUPGHOME`; import the public key again.

**rsync/ssh errors in the job output**: the off-host target refused adctl's
SSH key or host key. Use **Test connection** on the Backups page; it pins the
host key on first use and tells you which step failed. The marker file
`.adctl-connection-test` appearing on the target proves the path works.

**The last run says *local only***: no off-host target is configured. That is
allowed, but a DC-host disk failure then takes the backups with it.

## A group is not resolving on a host

`id user` does not show a group, or `getent group <group>` is empty, although
the Groups page shows the membership.

1. **Does the group have POSIX attributes?** Only groups with a `gidNumber`
   exist for Linux. The Groups page lists exactly those; **Domain controllers →
   POSIX audit** flags members without attributes. Create the group through
   adctl (it allocates the gid) or fix it with `adposix group ensure <name>`.
2. **Cache.** `id user` (a lookup without a login) may show the old answer
   for up to the revocation window (300 s); a new login shows the current
   one. To refresh every server at once use **Users → Revoke now**; on one
   host `sss_cache -u <user>` does the same.
3. **Which DC is the host talking to?** A host bound to the second DC sees a
   change only after replication; check **Domain controllers** for replication
   problems and compare `samba-tool group listmembers <group>` on both DCs.
4. **Open sessions.** A user who was already logged in keeps the groups of
   that session until logout; **Revoke now** with *Also end running
   sessions* ends them on every server.
5. **Nested groups.** SSSD resolves nesting, but every level needs a
   `gidNumber`. The Group permissions page marks nested groups.
6. **Not a login group after all?** Resolving a group and being allowed to log
   in are different things. **Group permissions →** the group shows on which
   hosts it grants login. On the host, with `access_provider = ad` (default),
   `/etc/sssd/conf.d/50-ad-access-filter.conf` must list the group's **DN** in
   `ad_access_filter`; with `simple`, `simple_allow_groups` in
   `/etc/sssd/sssd.conf` must contain its name.
7. **A whole login group is locked out after an OU change.** The group (or its
   OU) was moved or renamed, so its DN changed and the hosts' `ad_access_filter`
   still holds the old one. adctl re-applies the policy automatically for moves
   it makes (**Jobs** shows "Policy re-apply on … (login group DN changed)");
   for moves made elsewhere, run **Policy → Apply**, or wait for the hosts'
   `ad-access-filter.timer` (hourly). `journalctl -u ad-access-filter` on the
   host shows what it resolved. The host's SSSD log says `Access was denied`
   with the filter when this is the cause.
8. **A disabled user still logs in with an SSH key.** Only possible with
   `access_provider = simple` (the KDC is not involved in key logins). The `ad`
   provider checks `userAccountControl`/`accountExpires` in the account phase;
   within `pam_id_timeout` (5 s) of that user's previous lookup the cached
   state may still be used once.

## The service does not start, or every page errors

- `adctl-server` refuses to start when `hosts.yml` or `access_policy.yml` is
  missing at the configured inventory path (`--repo-root`, `--inventory`); the
  journal names the file.
- Pages that need the directory (Users, Groups, Group permissions, Dashboard)
  show an error when the primary DC container is not running: `podman ps` on
  the DC host, then **Domain controllers** once it is back.
- `adctl status` on the DC host summarises container, DC health and the web
  service in one screen.
