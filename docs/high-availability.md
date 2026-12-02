# High availability: second DC, replication, SYSVOL

## Rules

- Each DC is an **independent identity**: own hostname, IP, machine account,
  data directory and Podman host (another **physical** host in production).
- **Never share or copy a DC's data volume** to make another DC. A copied
  `sam.ldb` has the same invocationId and secrets and breaks replication
  silently. New DCs always **join** (`samba-dc-provision join`). Recovery uses
  `restore` with a new server name.
- Add capacity by joining another DC, never by cloning or scaling replicas.

## Joining DC2

1. Inventory: `dc2… dc_role: join dc_host_ip: …`, `dc_resolvers` including DC1.
2. `ansible-playbook playbooks/samba-dcs.yml --limit dc2…`
3. On DC2's host: `samba-dc-provision join` (Domain Admin password, interactive),
   then `systemctl start samba-dc`.
4. Verify:
   ```bash
   podman exec samba-dc samba-tool drs showrepl --summary        # [ALL GOOD] on both DCs
   podman exec samba-dc samba-tool dbcheck --cross-ncs            # no errors
   podman exec samba-dc host -t SRV _ldap._tcp.dc._msdcs.ad.example.com 127.0.0.1   # both DCs listed
   ```
5. Add DC2's IP to the OPNsense forwarders and to clients' resolvers.
6. Push SYSVOL (below) and enable the sync timer.

Measured in the lab (DC2 managed by systemd from the production Quadlet
template):
- C01: a group created on DC1 appears on DC2 and a DNS record added on DC1 is
  answered by DC2. Both DCs report `[ALL GOOD]`.
- C03: SSH logins succeed with either DC stopped, and unauthorized users stay
  denied. SSSD fails over through DNS SRV.

## SYSVOL

**Samba 4.22 has no SYSVOL replication (no DFS-R, no FRS).** Verified in C02:
a GPO created on DC1 replicates as a directory object, but its folder under
`sysvol/…/Policies/{GUID}` is **absent** on DC2.

Implemented method: **one-way push from the PDC emulator**
(`podman/sysvol-sync.sh`, installed as `samba-dc-sysvol-sync`):

- It refuses to run unless the local DC holds the PDC emulator role. GPMC edits
  GPOs on the PDC emulator by default, so that's the single source of truth.
- Copies `sysvol/` with tar, swaps it atomically on each peer, then runs
  `samba-tool ntacl sysvolreset` + `sysvolcheck` there. ACLs are rebuilt from
  AD on each DC, so differing idmap ranges between DCs don't matter.
- Peers are reached with `ssh <host> podman exec -i samba-dc …` using a
  dedicated key that is restricted to that command in `authorized_keys`.
- Schedule: a systemd timer on the PDC emulator host (e.g. every 10 min), plus a
  manual run after GPO edits.

Operational rule: **edit GPOs only on the PDC emulator.** Changes made directly
on another DC's SYSVOL are overwritten at the next push.

After a PDC-emulator role transfer, move the timer to the new holder. The
script also refuses to push from the wrong DC.

## FSMO

DC1 holds all roles after provisioning. Keep them there in a two-DC setup.
Transfer (planned): `samba-tool fsmo transfer --role=all` on the target.
Seize (DC1 permanently lost): `samba-tool fsmo seize --role=all` on DC2, then
demote the dead DC ([backup-restore.md](backup-restore.md#single-dc-loss)).
