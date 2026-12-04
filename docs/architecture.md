# Architecture

```
                         ┌─────────────── LAN / VPN only ────────────────┐
  Windows clients ──┐    │                                               │
  (domain-joined,   │    │  Podman host A            Podman host B       │
   GPO, RSAT)       ├───►│  ┌──────────────┐         ┌──────────────┐    │
                    │    │  │ samba-dc     │◄──DRS──►│ samba-dc     │    │
  Linux clients ────┤    │  │ dc1 (macvlan │  repl.  │ dc2 (macvlan │    │
  SSSD + adcli      │    │  │ IP .10)      │         │ IP .11)      │    │
  Ansible policy    │    │  │ /srv/samba-dc│         │ /srv/samba-dc│    │
                    │    │  └──────┬───────┘         └──────┬───────┘    │
  NixOS clients ────┘    │         │ SYSVOL push (PDC → peers, rsync-like)│
  (native module)        │         └──────────────────────────┘           │
                         │  OPNsense Unbound: conditional forward of the  │
                         │  AD zone + _msdcs to dc1/dc2; DCs forward all  │
                         │  other names to OPNsense                       │
                         └───────────────────────────────────────────────┘
        Ansible control node: access_policy.yml (git) ──► sssd.conf
                                                          sudoers.d
                                                          directory ACLs
```

## Responsibilities

| Concern | Lives in | Mechanism |
|---|---|---|
| Users, passwords, Kerberos | Samba AD | `samba-tool`, RSAT, `adposix` |
| uidNumber / gidNumber / home / shell | Samba AD (RFC2307 attributes, no schema extension) | `adposix` (allocation, audit), RSAT Attribute Editor |
| Group membership | Samba AD | RSAT, `adposix member` |
| Which groups may log in to which hosts | Ansible `access_policy` | SSSD `access_provider = simple` |
| Sudo rules | Ansible `access_policy` | `/etc/sudoers.d/50-ad-access-policy`, `visudo`-validated |
| Directory owner/mode/ACLs | Ansible `access_policy` | non-recursive `file` + `acl` (access + default ACLs) |
| Windows policy | GPOs (GPMC on Windows) | SYSVOL; kept separate from Linux enforcement |
| Emergency access | Ansible `local_breakglass` | local user, local sudoers, excluded from SSSD |

## Key decisions

- **Samba 4.22 on Debian 13 (Heimdal KDC)**, built locally from a digest-pinned
  base with exact package versions ([image.md](image.md)). The samba-in-kubernetes
  `samba-ad-server` image (Samba 4.24.7, Fedora 44, MIT KDC) was evaluated and
  rejected. Its sambacc config carries `admin_password` and user passwords in
  JSON (`/etc/samba/container.json`), and its default command
  (`run --setup=provision --setup=populate`) provisions at container start.
  Both conflict with "no passwords in manifests" and "never provision on
  restart". MIT-KDC AD support is also the less mature Samba option.
- **Rootful Podman, `CAP_SYS_ADMIN` only, not `--privileged`**. This is
  measured, not assumed ([privileges.md](privileges.md)). Rootless and
  user-namespaced runs cannot set `security.NTACL` xattrs and are not supported.
- **Dedicated LAN IP per DC via macvlan.** No port publishing, NAT or load
  balancer in front of a DC.
- **Provisioning is separate from startup.** The normal start path (`run`,
  Quadlet, StatefulSet) refuses empty or partial volumes. Creation is an
  explicit one-shot `provision`, `join` or `restore` that refuses non-empty volumes.
- **Secrets come from files only** (Podman secrets / Kubernetes Secret volumes).
  `samba-tool` runs in-process so passwords never appear in argv, environment
  variables or logs. This is verified by test A04.
- **Login access uses SSSD's `simple` access provider** with groups derived
  from Ansible. `ad_gpo_access_control = disabled` is set explicitly
  ([linux-clients.md](linux-clients.md#gpo)).
- **Sudo comes from local files only** (`sudoers: files`), never from LDAP/SSSD.
  Domain Admins get nothing on Linux unless a policy rule names a group.
- **Numeric IDs are allocated on the PDC emulator only**, using an atomic
  compare-and-swap on the standard RFC2307 `msSFU30MaxUidNumber` /
  `msSFU30MaxGidNumber` counters ([posix-identities.md](posix-identities.md)).

## Phases

| Phase | Scope | State |
|---|---|---|
| A | single DC, Linux clients, Windows client | Linux: implemented + tested in lab and on VMs (Rocky 9, Ubuntu 20.04, **NixOS 25.11 via the native module**); Windows: tested on the VM pilot (W01) |
| B | POSIX identities, group policies | implemented + tested in lab |
| C | second DC, backup/restore | implemented + tested in lab (single host; production needs two physical hosts) |
| D | Kubernetes | implemented + **tested on a real two-node k3s cluster** (new domain, both DCs, SYSVOL sync, encrypted backup, isolated restore, client join/failover): [kubernetes.md](kubernetes.md), [results](../tests/results/k8s-pilot-2026-12-04.md) |
| E | migration of existing servers | runbook only |
