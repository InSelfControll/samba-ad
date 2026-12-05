# Samba AD for centralized Windows/Linux identity and Linux access management

Containerized Samba Active Directory (RFC2307 POSIX attributes), SSSD on Linux
(`ldap_id_mapping = false`), Ansible as the single source of Linux access
policy. Podman Quadlets first; Kubernetes manifests second.

**AD holds** users, passwords, uidNumber/gidNumber, home/shell and group
memberships. **Ansible holds** which AD groups may log in where, which groups
get which sudo commands, and which groups own or can access which directories.

> Status: the Podman pilot (phases A–C) is implemented and tested in a
> disposable Podman lab on one host. Windows tests and production values are
> still open. See [docs/acceptance-results.md](docs/acceptance-results.md). Do
> not migrate production authentication until the pilot and recovery tests pass
> on the real network ([docs/migration-runbook.md](docs/migration-runbook.md)).

> **Reference environment (since 2026-12-05):** the domain runs on the
> Kubernetes cluster (`ADK8S.INTERNAL`, DC pods on vlan11, admin web app at
> `https://10.0.11.2:8443`) and every test machine joins that domain
> ([docs/kubernetes.md](docs/kubernetes.md)). The controller host no longer runs
> a domain: its container lab (`tests/lab`, `ad.example.com`) was stopped and
> its Quadlets moved aside (data kept in `/var/lib/adlab`). The lab scripts and
> `tests/acceptance.sh` remain for disposable local runs but are not the
> reference any more.

## Layout

| Path | What |
|---|---|
| `image/` | DC image: Containerfile, pinned versions, entrypoint (`run`/`provision`/`join`/`restore`/`backup`), `adposix` identity tool |
| `podman/quadlet/` | Quadlet templates (single source, rendered by Ansible) |
| `podman/*.sh` | provisioning wrapper, encrypted backup, SYSVOL sync |
| `ansible/` | roles `samba_dc_podman`, `ad_client_join`, `sssd_client`, `access_policy`, `local_breakglass`; example + lab inventories; the access-policy data model |
| `nixos/` | native NixOS client module, evaluation test, booted pilot VM config ([docs/nixos-client.md](docs/nixos-client.md)) |
| `k8s/` | Kustomize base + one overlay per DC identity + provisioning Jobs |
| `admin/` | `adctl` installer/operator CLI, `adctl-server` web admin + API, `adctl-core` shared logic |
| `tests/` | Podman lab, acceptance suite, isolated restore test, results |
| `docs/` | architecture, runbooks, procedures |

## Documentation

1. [Architecture](docs/architecture.md)
2. [Discovery questionnaire and placeholders](docs/discovery.md)
3. [DC image: provenance, pinning, updates](docs/image.md)
4. [Container privileges (measured)](docs/privileges.md)
5. [Podman deployment](docs/deployment-podman.md) and [network ports/firewall](docs/network-and-firewall.md)
6. [DNS and OPNsense integration](docs/dns-opnsense.md)
7. [POSIX identities and `adposix`](docs/posix-identities.md)
8. [Authorization model](docs/authorization-model.md)
9. [Linux clients: SSSD, offline, revocation, GPO](docs/linux-clients.md)
10. [Windows administration](docs/windows-administration.md)
11. [High availability, replication, SYSVOL](docs/high-availability.md)
12. [Backup and recovery](docs/backup-restore.md)
13. [Kubernetes](docs/kubernetes.md)
14. [NixOS client](docs/nixos-client.md)
15. [Migration runbook](docs/migration-runbook.md) and [rollback runbook](docs/rollback-runbook.md)
16. [Acceptance test results](docs/acceptance-results.md)
16. [Installer: `adctl install`](docs/installer.md) and [web admin](docs/admin-app.md)

## Quick start (one host, one command)

`adctl` is a single binary that embeds the image recipe, the Quadlet templates,
the admin scripts and the Ansible tree, and installs the whole stack on a fresh
rootful Podman host (RHEL or Debian family). Details: [docs/installer.md](docs/installer.md).

```bash
cd admin && cargo build --release && cd ..
sudo admin/target/release/adctl install          # asks realm, NetBIOS, DC IP, interface, ... and the passwords (no echo)
# or unattended:
admin/target/release/adctl answers-example > dc1.toml   # edit it
sudo admin/target/release/adctl install --answers-file dc1.toml --admin-password-file /root/admin.pw --user-password-file /root/alice.pw
sudo adctl status
sudo adctl install --join --join-server dc1.ad.example.com ...   # additional DC on another host
sudo adctl uninstall             # removes units/web admin/venv, KEEPS /srv/samba-dc
```

The result: `samba-dc.service` (Quadlet, image pinned by digest), a provisioned
domain under `/srv/samba-dc`, the identity model seeded (`adposix` range,
`linux-users`, `linux-identity-admins/viewers`, delegated join account), an
Ansible venv + inventory under `/opt/adctl` and `/var/lib/adctl`, and the web
admin (`adctl serve`) at `https://<web_bind>/`.

## Quick start (lab)

```bash
image/build.sh                     # build the pinned DC image
python3.12 -m venv .venv && .venv/bin/pip install ansible-core
.venv/bin/ansible-galaxy collection install ansible.posix community.general containers.podman
podman build -t localhost/adlab-client:rocky9   -f tests/lab/Containerfile.rocky9   tests/lab
podman build -t localhost/adlab-client:debian13 -f tests/lab/Containerfile.debian13 tests/lab
tests/lab/lab.sh up                # DC1 provision + start, seed identities, 3 clients
tests/lab/lab.sh ansible           # Linux client roles
tests/lab/lab.sh dc2               # second DC (runs from the production Quadlet)
tests/acceptance.sh all            # writes tests/results/<timestamp>-all.md
tests/lab/lab.sh down
# or all of the above from scratch: tests/run-all.sh
```

Validation that needs no lab:

```bash
(cd ansible && ../.venv/bin/ansible-lint --offline roles/ playbooks/)
for o in base dc1 dc2 ops; do .venv/bin/python k8s/render.py k8s/$o; done > /tmp/k8s.yaml
.venv/bin/kubernetes-validate -k 1.33.0 --strict /tmp/k8s.yaml k8s/jobs/*.yaml k8s/ops/restore-test/*.yaml
podman run --rm -v $PWD/nixos:/src:ro,Z docker.io/nixos/nix nix-instantiate -E \
  '(import /src/test/eval.nix { nixpkgs = builtins.fetchTarball "https://github.com/NixOS/nixpkgs/archive/nixos-25.11.tar.gz"; }).system'
```

## Roadmap

**Built, UNVERIFIED on real hardware:**

- **macOS clients** — role `macos_client` (same `access_policy` data model),
  onboarding detection in `adctl`, in-app help and a verification checklist.
  **No Mac was available: nothing has run on macOS.** 46 unit checks run the
  generated scripts against stand-ins for the macOS tools (commands, order,
  idempotence, no password in any argument). See
  [docs/macos-clients.md](docs/macos-clients.md) before using it.
  - Bind with `dsconfigad`, `-uid uidNumber -gid gidNumber -ggid gidNumber` so
    UID/GID equal the Linux hosts; `-nogroups` (no AD group becomes a local
    administrator); mobile accounts for offline logins.
  - Login policy: `access_policy` login groups nested into
    `com.apple.access_ssh` and `com.apple.access_loginwindow` (`dseditgroup`),
    local administrators first.
  - Sudo: `/private/etc/sudoers.d/50-ad-access-policy` from the same template,
    validated with `visudo -cf`.
  - Directories: `chmod +a` entries with `file_inherit,directory_inherit`,
    never recursive.
  - No Python on the Mac (Ansible `raw` + `script` only).
  - Not implemented: login messages, `local_breakglass` (the role only
    requires an existing local administrator).

Planned, **not started**:

- **FreeBSD clients**: possible later (`sssd` from ports, `pam_sss`, `nsswitch.conf`,
  ZFS/UFS NFSv4 ACLs instead of POSIX ACLs); not evaluated.
