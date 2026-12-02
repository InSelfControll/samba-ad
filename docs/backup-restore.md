# Backup and recovery

## What is backed up

| Item | How | Where |
|---|---|---|
| AD database, secrets, SYSVOL, smb.conf | `samba-tool domain backup offline` (Samba-supported; takes the DB locks, consistent while the DC runs) | encrypted bundle |
| Deployment config (Quadlets, `dc.env`, `backup.env`) and image reference/digest | `tar` of `CONFIG_PATHS` + `deployment-info.txt` | same bundle |
| Linux policy, roles, inventories | git (this repository) | your git remote |
| Ansible vault, break-glass hashes | git (vault-encrypted) | your git remote |
| Backup GPG **private** key, vault password, Administrator password | **offline** (password manager / sealed envelope / HSM) | never on DC hosts |

**A copy of the live database volume is not a backup.** It isn't
transaction-consistent and restores a clone of a DC identity. Only bundles
made by `samba-tool domain backup` (and verified by a restore test) count.

## Schedule, retention, objectives

| | Default | Notes |
|---|---|---|
| Frequency | daily (`samba-dc-backup.timer`, 02:17 ± 15 min) | on the PDC emulator; optionally on DC2 too |
| Local retention | 7 bundles | `KEEP_LOCAL` |
| Off-host retention | 30 daily + 12 monthly | enforced on the backup host (it has delete rights; DC hosts don't) |
| RPO | 24 h | replication with a 2nd DC covers single-DC loss with RPO ≈ 0 |
| RTO single DC | < 1 h | re-join a fresh DC |
| RTO full domain | < 4 h | restore + re-join |
| Restore test | monthly + after every Samba upgrade | `tests/restore-test.sh` procedure in an isolated network |

## Backup flow (`podman/dc-backup.sh`)

1. `podman exec samba-dc samba-tool domain backup offline`.
2. Bundle = AD backup + deployment info + config tar.
3. `gpg --encrypt` to the backup **public** key (`/etc/samba-dc/gnupg` holds
   only the public key). The plaintext only exists in a 0700 temp dir that is
   removed on exit.
4. `sha256sum`, `rsync` to `OFFHOST_TARGET` over SSH with a dedicated key.
5. Prune local bundles beyond `KEEP_LOCAL`.

Measured (test C04): a 1.7 MB bundle created, encrypted, copied and
checksum-verified off-host.

## Restore test in an isolated network (monthly)

`tests/restore-test.sh` does this in the lab. On real infrastructure, do the
same on an isolated VLAN or a host with no route to production:

1. Fetch the newest bundle, `sha256sum -c`, `gpg --decrypt` (private key
   brought in only for the test).
2. `samba-dc-provision restore ad-backup.tar.bz2 DCR` on **empty** volumes, with
   a new server name, on an `--internal` network.
3. Start it; check: `dc-health`; domain SID equal to production; `adposix show
   <user>` IDs; `kinit <user>`; SRV records; all FSMO roles on DCR.
4. Confirm the isolation (no route to production DCs), then destroy it.

Measured (C04): restored DC `DCR` came up ready, domain SID matched, alice
`uidNumber` 200000 intact, `kinit alice` succeeded, all 7 FSMO roles on DCR,
and no reachability to the lab network.

> Never connect a restored DC to the production network while the production
> domain is alive. It shares the domain identity.

<a name="single-dc-loss"></a>
## Single DC loss (the other DC is healthy)

1. Confirm the dead DC is really gone. Don't let it come back with old data.
2. If it held FSMO roles: on the surviving DC `samba-tool fsmo seize --role=all`.
3. Remove it from the directory: `samba-tool domain demote --remove-other-dead-server=DC1`.
4. Remove leftover DNS records for it (`samba-tool dns query … ` / `dns delete`).
5. Wipe its data directory, rebuild the host, **join** it as a new DC (it may
   reuse the old hostname/IP once step 3 is done): `samba-dc-provision join`.
6. Re-run `samba-dc-sysvol-sync` from the PDC emulator.
7. `drs showrepl` on both DCs, then client failover test (C03).

## Complete domain loss (no DC survives)

1. Isolate the network segment, or make sure every old DC is down for good.
2. On a fresh host: `samba-dc-provision restore <bundle> <NEWNAME>` with the
   newest verified bundle. The restored DC holds all FSMO roles and a fresh
   invocationId.
3. Start it. Point OPNsense forwarders and member resolvers at its IP (or
   reuse the old DC's IP).
4. Join a second DC (`join`) as soon as possible, then sync SYSVOL.
5. Changes after the backup (new users, password changes, machine password
   rotations) are lost. Expect to re-join members whose machine password
   changed after the backup (`adcli testjoin` fails → [re-join](linux-clients.md#re-joining)).
6. Reset `krbtgt` twice (10 h apart) if compromise is suspected.
