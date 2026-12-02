# Discovery questionnaire

Everything below is a **placeholder** until you supply real values. Fill in
this table, then update `ansible/inventories/<env>/` from it. No value here is
inferred.

| # | Item | Placeholder in repo | Your value | Notes |
|---|---|---|---|---|
| 1 | AD DNS domain (subdomain of a domain you own) | `ad.example.com` | | Never `.local`. The parent zone stays where it is; only the AD subdomain is served by Samba |
| 2 | Kerberos realm | `AD.EXAMPLE.COM` | | Upper-case AD domain |
| 3 | NetBIOS domain name | `EXAMPLE` | | ≤ 15 chars, no dots; must not collide with existing workgroups |
| 4 | DC hostnames | `dc1`, `dc2` | | Permanent: renaming a DC means demote + rejoin |
| 5 | DC dedicated IPs | `192.0.2.10`, `.11` | | Static, outside DHCP pools, reserved in OPNsense |
| 6 | Podman host parent interface / VLAN | `eth0` | | For macvlan; the switch port must allow multiple MACs |
| 7 | LAN subnet / gateway | `192.0.2.0/24`, `.1` | | |
| 8 | DNS forwarders for non-AD names | `192.0.2.1` | | OPNsense Unbound; must not be a DC |
| 9 | NTP sources | host chrony | | DC hosts must already be time-synced |
| 10 | Podman hosts (≥ 2 physical) | `dc1`/`dc2` hosts | | OS, Podman ≥ 4.6, filesystem for `/srv/samba-dc` (ext4/xfs/btrfs) |
| 11 | Kubernetes: CNI, Multus, macvlan, storage classes, node labels | `local-xfs`, `LAN_PARENT_IFACE` | | Phase D only |
| 12 | Linux distributions/versions in scope | Rocky 9, Debian 13 (lab) | | Add every distro + version you run; the role supports RHEL- and Debian-family |
| 13 | NixOS hosts | none | | |
| 14 | Existing local users/groups with numeric IDs | — | | Collect `getent passwd`/`getent group` from every host (see below) |
| 15 | Existing file ownership that must be preserved | — | | Per data directory: owner/group numeric IDs |
| 16 | Existing AD domains / identity services that must remain intact | — | | Other forests, FreeIPA, LDAP, Entra Connect, RADIUS on OPNsense, etc. Do not reuse their DNS names or NetBIOS names |
| 17 | Numeric ID range to reserve | `200000-299999` | | Chosen only after step 14 (`adposix range set --existing`) |
| 18 | Backup target (off-host) and GPG recipient | — | | Private key kept offline |
| 19 | Join account OU | `OU=Linux,OU=Computers` | | |

## Collecting existing IDs (read-only)

```bash
# on every Linux host, as root — writes nothing on the host
getent passwd > /tmp/$(hostname -s).passwd
getent group  > /tmp/$(hostname -s).group
find /srv /data /home -xdev -printf '%U %G %p\n' 2>/dev/null | awk '{print $1, $2}' | sort | uniq -c | sort -rn > /tmp/$(hostname -s).owners
```

Then, on the PDC emulator, check a candidate range against all of them:

```bash
podman cp host1.passwd samba-dc:/tmp/ && podman exec samba-dc adposix range set \
  --uid 200000-299999 --gid 200000-299999 --existing /tmp/host1.passwd --existing /tmp/host1.group
```

`range set` refuses a range that overlaps local IDs from the supplied files.

## Existing identity services

Before provisioning, confirm and record:
- No existing AD/Samba domain uses the chosen DNS domain, realm or NetBIOS name
  (`dig SRV _ldap._tcp.<domain>`, `nmblookup -M <NETBIOS>` on the LAN).
- OPNsense services that authenticate users (VPN, captive portal, web GUI LDAP)
  keep their current backends until the [migration runbook](migration-runbook.md)
  explicitly moves them.
