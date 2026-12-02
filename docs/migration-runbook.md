# Migration runbook (phase E): existing servers to AD identities

**Entry criteria (all must hold, with evidence in `tests/results/`):**
phases A–C passed on the real pilot network, including Windows W01, SELinux
re-tests, an isolated restore on real infrastructure, and the rollback runbook
rehearsed on one non-critical host.

## 1. Inventory (read-only)

For every host: OS/version, local users/groups with UID/GID, sudoers, SSH
`AllowUsers/AllowGroups`, PAM changes, `authorized_keys`, services running as
local users, NFS exports/mounts (numeric IDs cross hosts!), data directories
with their owners (`find … -printf '%U %G'`). See [discovery.md](discovery.md).

## 2. ID mapping decision per account

| Case | Action |
|---|---|
| Person with the same UID on all hosts | create in AD with `--uid <existing>` (ID preserved, no chown needed) |
| Person with different UIDs on different hosts | pick one target UID (usually a new one from the range); add to the migration map |
| Service accounts (daemons) | **stay local**, unless they are shared across hosts and must authenticate |
| Shared groups | create in AD with `--gid <existing>` where consistent; else map |

Build `migration-map.csv`: `host,path,old_uid,old_gid,new_uid,new_gid,reviewer`.
It is **reviewed and signed off** before any ownership change.

## 3. Create identities in AD

```bash
podman exec samba-dc adposix group ensure <group> --gid <old_gid>
podman exec -i samba-dc adposix user ensure <user> --uid <old_uid> --primary-group <group> --password-stdin < pwfile
podman exec samba-dc adposix audit --existing /tmp/<host>.passwd --existing /tmp/<host>.group
```

Collisions between AD and local names: rename one side **before** enabling
SSSD on the host. With `use_fully_qualified_names = false`, a name that exists
in both places resolves by NSS order. The roles produce `files sss` (verified
on Rocky 9 with authselect and on Debian 13), so the local entry wins and the
AD user can't log in under that name. That's still a broken state, not a safe
one. `filter_users`/`filter_groups` additionally guarantee that root, the
break-glass user and the admin groups never resolve from AD, whatever the order.

## 4. Per host (one host, then a canary group, then the rest)

1. Confirm the break-glass account works **before** touching PAM.
2. Add the host to the right inventory group. Run `linux-clients.yml --check
   --diff --limit <host>`, review, then apply.
3. Verify: `id <user>` matches the plan, SSH login of an allowed and a
   disallowed user, sudo allowed/denied.
4. Ownership changes **only** per the reviewed map, never `chown -R` blindly.
   Use a script that reads the map, records the previous owner of each path
   (`find -printf` dump), and supports `--dry-run`:
   ```bash
   # example per-path step from the map (old 1001 -> new 200017)
   find /srv/data -xdev -uid 1001 -printf '%p\t%U\t%G\n' > /root/chown-undo-$(date +%F).tsv
   find /srv/data -xdev -uid 1001 -exec chown -h 200017 {} +
   ```
   Keep the undo file. NFS: change IDs on all clients of an export in the same
   window.
5. Remove the migrated local account **only after** a grace period
   (`usermod -L` first; delete after 30 days).
6. Record the result in the host's migration log.

## 5. Services that authenticate users

Move them (VPN, web apps via LDAP/Kerberos, OPNsense GUI) one at a time to
AD, using service accounts with least privilege, LDAPS/Kerberos only.

## Exit criteria per host

`changed=0` on re-run; allowed/denied login + sudo matrix verified; no files
owned by unmapped UIDs (`find / -xdev -nouser -o -nogroup`); break-glass tested.
