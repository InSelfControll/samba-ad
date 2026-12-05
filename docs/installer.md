# `adctl`: one-command installer and operator CLI

`adctl` is a single static-ish Rust binary (`admin/adctl`, ~14 MB) that turns a
fresh **rootful Podman host** (RHEL family or Debian family) into a working
Samba AD domain controller plus the adctl web admin, with one command:

```sh
adctl install                         # interactive: asks what it needs
adctl install --answers-file dc1.toml # unattended (passwords via file/stdin)
adctl install --join --join-server dc1.ad.example.com   # additional DC
adctl status
adctl uninstall                       # keeps the AD data
adctl uninstall --purge-data          # asks you to type the realm
```

It is the executable form of [deployment-podman.md](deployment-podman.md): the
same image, the same Quadlet templates, the same `samba_dc_podman` role
variables, the same seed commands as `tests/lab/lab.sh seed`.

## What is embedded, and why `adctl serve`

Everything the installer needs is compiled into the binary with `rust-embed`
(`debug-embed`, so debug builds embed too):

| Embedded | From | Used for |
|---|---|---|
| Containerfile, `versions.env`, `bin/*` | `image/` | `podman build` with exactly the pins of `image/build.sh` |
| `quadlet/*.j2`, `dc-provision.sh`, `dc-backup.sh`, `dc-restore-test.sh`, `sysvol-sync.sh` | `podman/` | units rendered with **minijinja** (Ansible's Jinja settings), scripts installed to `/usr/local/sbin` |
| `roles/samba_dc_podman/templates/*.j2` | `ansible/` | `/etc/samba-dc/dc.env`, `backup.env` |
| the whole `ansible/` tree (minus the lab inventory) | `ansible/` | the managed repository under `/var/lib/adctl/repo` |
| `askpass-file`, `seed_join_delegation.py` | `admin/deploy`, `admin/adctl/assets` | adctl-server SSH onboarding; join-account delegation (same SDDL as `lab.sh seed`) |

The templates stay **single-source**: Ansible and adctl render the same files.
`admin/adctl/tests/fixtures/` holds Ansible-rendered golden files for two
variable sets; a unit test asserts that minijinja produces byte-identical
output (`tests/regen-fixtures.sh` regenerates them with the repo's `.venv`).

**Web admin:** instead of embedding a second binary, `adctl-server` became a
library crate with a thin `main.rs`, and `adctl serve` calls
`adctl_server::serve(Config)`. One build, one artifact, no ordering problem
between crates; the installed unit runs `/usr/local/sbin/adctl serve` with
`/etc/adctl/adctl.env`. `adctl-server` itself is unchanged in behaviour (the
only addition is `--askpass`/`ADCTL_ASKPASS`, so the helper no longer has to
live inside a git checkout). The installer always configures the `podman`
execution backend (`ADCTL_BACKEND` is not written to `adctl.env`, the default);
the same binary serves a Kubernetes-hosted domain from a container with
`ADCTL_BACKEND=kubernetes` ([kubernetes.md](kubernetes.md#admin-web-app)),
where `admin/deploy/k8s/entrypoint.sh` plays the installer's part for the
managed repository (inventory seeded once, roles refreshed on every start,
git-initialised).

## What `adctl install` does

Each step prints `ok` / `changed` / `skip` lines and is safe to re-run.

1. **Preflight (and host packages).** root; RHEL- or Debian-family OS; installs
   `attr acl git iputils`, and for the web admin a Python ≥ 3.11 (`python3.12`
   on RHEL, `python3-venv` on Debian) plus the OpenSSH client
   (`openssh-clients` / `openssh-client`: adctl-server needs `ssh`,
   `ssh-keygen`, `ssh-keyscan`), unless `no_package_install`; Podman ≥ 4.6 and
   rootful; host time synchronised (`timedatectl`/`chronyc`/an active NTP unit;
   `skip_time_check` only for isolated test hosts); `data_root/state` supports
   `user.*` and `security.*` xattrs and POSIX ACLs; the parent interface exists
   (macvlan); the DC IP answers neither `ping` nor `arping -D` (skipped once the
   data directory already holds a DC).
2. **DC image.** Builds `localhost/samba-ad-dc:<IMAGE_TAG>` from the embedded
   Containerfile with the pins of `image/versions.env`, or `podman pull`s the
   reference given in `image` (must be `…@sha256:…`). The Quadlet always
   references the image **by digest** (`localhost/samba-ad-dc@sha256:…`,
   `Pull=never`).
3. **Directories, units, env files, scripts.** `data_root` (0700) with
   `etc/` and `backup/` (0700) and **`state/` (0755)** — `state/` is
   `/var/lib/samba` in the container and Samba reads SYSVOL as the requesting
   user's uid, so it must be traversable by everyone (`private/` inside it
   stays 0700, enforced by Samba). A `state/` left at 0700 by an earlier
   version is repaired and reported as `changed` (that mode denied SYSVOL to
   every non-root principal and broke Windows Group Policy — see
   `docs/acceptance-results.md`, pilot bug). Then
   `/etc/containers/systemd/samba-dc.{network,container}`,
   `/etc/systemd/system/samba-dc-backup.{service,timer}`,
   `/etc/samba-dc/{dc,backup}.env` (0600, no secrets),
   `/usr/local/sbin/samba-dc-{provision,backup,sysvol-sync}`; `daemon-reload`
   only when a unit changed. Refuses if the data directory holds a DC of a
   **different realm**, or partial state (sam.ldb without smb.conf or vice
   versa).
4. **Provision / join.** Only when `data_root/state/private/sam.ldb` does not
   exist. Runs the installed `samba-dc-provision provision|join` with the
   Administrator password on **stdin**; the script stores it as a transient
   podman secret for the one-shot container and removes it afterwards. An
   existing domain is **never** re-provisioned (exit 66 from the script is
   reported as such).
5. **Start.** `systemctl start samba-dc.service` (Quadlet units start at boot
   through their `[Install]` section) and waits for `podman exec samba-dc
   dc-health` (`--health-timeout`, default 300 s). **Re-run / upgrade:** when
   the DC already exists and a unit changed in step 3 (typically a new image
   digest after an `IMAGE_TAG` bump in the binary), the running
   `samba-dc.service` is restarted so the change applies, reported as
   `changed samba-dc.service restarted`; otherwise `ok … active`. The backup
   timer is enabled only when `backup_gpg_recipient` and
   `backup_offhost_target` are set.
6. **Seed** (first DC only): `adposix range set` (default `200000-299999`;
   refuses to change an existing different range), groups `linux-users`,
   `linux-identity-admins`, `linux-identity-viewers` and the login/sudo groups
   the example policy references, the delegated join account
   (`svc-linux-join`, random password kept in `/etc/adctl/secrets/join_password`)
   with the `OU=Linux,OU=Computers` delegation, and the first web administrator
   (`admin_user`, password asked once, member of `linux-identity-admins`).
7. **Ansible control node.** `python3 -m venv /opt/adctl/venv`,
   `pip install ansible-core`, collections `ansible.posix community.general
   containers.podman`; the embedded `ansible/` tree in `/var/lib/adctl/repo`
   (a git repository adctl-server commits to) with `inventories/prod/`:
   `hosts.yml` (the DC in `samba_dcs`, empty `production`/`staging` groups),
   `group_vars/all/domain.yml` (from the answers; `ad_join_password` is a file
   lookup of the secret), `access_policy.yml` (copied from the example once,
   then owned by you). `/opt/adctl/bin/adctl-ansible` wraps
   `ansible-playbook -i inventories/prod/hosts.yml playbooks/linux-clients.yml`.
8. **Web admin.** Copies itself to `/usr/local/sbin/adctl`, writes
   `/etc/adctl/adctl.env` and `adctl.service`, starts it on `web_bind`, waits
   for the port. Answers are saved to `/etc/adctl/answers.toml` (no passwords).
9. **Summary**: URLs, every command that ran (argv only), where secrets live.

### Installed layout

| Path | Content |
|---|---|
| `/srv/samba-dc` (`data_root`, 0700) | `state/` (**0755**: sam.ldb, SYSVOL, …; `state/private/` 0700), `etc/smb.conf` (0700), `backup/` (0700) — **the domain** |
| `/etc/samba-dc/` | `dc.env`, `backup.env` (0600) |
| `/etc/containers/systemd/`, `/etc/systemd/system/` | Quadlets and backup units, `adctl.service` |
| `/etc/adctl/` | `answers.toml`, `adctl.env`, `secrets/join_password` (0700/0600) |
| `/opt/adctl/` | `venv/`, `bin/adctl-ansible`, `bin/askpass-file` |
| `/var/lib/adctl/` | `repo/` (ansible tree + prod inventory, git), `state/` (TLS cert/key, SSH key, audit log, job logs) |
| `/usr/local/sbin/` | `adctl`, `samba-dc-provision`, `samba-dc-backup`, `samba-dc-restore-test`, `samba-dc-sysvol-sync` |

## Answers

`adctl answers-example` prints a complete TOML file. Required: `realm`
(upper case, ≥ 2 labels, never `.local`), `netbios` (≤ 15, upper case),
`dc_hostname`, `dc_ip`, `parent_iface`, `lan_subnet` (must contain `dc_ip`
and `lan_gateway`), `lan_gateway`, `dns_forwarders` (never the DC itself),
`web_bind`, `admin_user`. Optional: `data_root`, `uid_range`/`gid_range`,
`other_dc_ips`, `join_server`, `image`, `ntp_servers`, `ad_site`,
`backup_*` (below), `join_account`, `ansible_core_spec`, `network_driver`
(`macvlan`, or `bridge` for isolated test hosts), `skip_time_check`,
`no_package_install`. Every field has a `--flag`; flags override the file;
missing answers are asked interactively (with defaults guessed from the
host's default route) or fail with `--non-interactive`.

**Backups** (`backup.*` answers; the step *Backup encryption key* runs on the
first DC): `backup_generate_key = true` generates the OpenPGP key pair during
install — the passphrase is asked twice, or read from
`--backup-passphrase-file FILE` (0600) or line 3 of `--password-stdin`; only
the public key goes into `/etc/samba-dc/gnupg`, the private key is written to
`backup_private_key_out` (default `/root/adctl-backup-key-<domain>.asc`,
0600) and **must be moved off-host**. Or `backup_public_key_file = "/path.asc"`
imports your own public key (`backup_gpg_recipient` may pin its fingerprint).
`backup_offhost_target = "[user@]host:/path"` (rsync over SSH with adctl's key
and pinned host keys; empty = local only), `backup_keep_local` (1–365),
`backup_calendar = "*-*-* HH:MM:00"`. The timer is enabled as soon as a key is
configured; the summary prints **WARNING: BACKUPS ARE NOT CONFIGURED** (or
*not copied off-host*) otherwise. Re-runs keep settings made later on the web
admin's Backups page. Host packages `gnupg2`/`gnupg` and `rsync` are installed
in preflight.

**Passwords** are never accepted in argv or environment:

- interactive: no-echo prompt (twice for new passwords, ≥ 12 characters);
- `--admin-password-file FILE`, `--user-password-file FILE` (must be 0600);
- `--password-stdin`: line 1 = domain Administrator, line 2 = first web
  administrator (only read when that account is created).

## `--join`

`adctl install --join --join-server dc1.ad.example.com --other-dc-ip 192.0.2.10 …`
renders `dc.env` with `JOIN_SERVER`, puts the existing DCs after this one in
`DC_RESOLVERS`, runs `samba-dc-provision join` (Domain Admin password on stdin)
and starts the DC. Seeding, the Ansible venv and the web admin are skipped
(`--dc-only` is implied; the web admin lives on the first DC's host), but the
binary is still copied to `/usr/local/sbin/adctl` so `adctl status` and
`adctl uninstall` work there. Then run `samba-dc-sysvol-sync` on the PDC
emulator host ([high-availability.md](high-availability.md)).

Join mode was run end to end on 2026-12-03 between two nested Podman hosts
(Debian 13 = DC1, Rocky 9 = DC2) on one shared network with the **macvlan**
driver, i.e. the production network layout: `samba-dc-provision join`
replicated all partitions from `dc1.test.adctl.example`, `dc-health` was
`ready` after 3 s, `samba-tool drs showrepl --summary` printed `[ALL GOOD]` on
both DCs, the admin created on DC1 was visible on DC2, and `adctl status` on
DC2 reports `replication [ALL GOOD]` with the web admin/venv/repo shown as
*not installed (DC-only host)* instead of failures (that was a bug). A second
and third run changed nothing. Details in
[acceptance-results.md](acceptance-results.md#adctl-tooling).

## `adctl status`, `adctl uninstall`

`status` checks answers, AD data (and its realm), image presence, the four
units, `dc-health`, `samba-tool domain info`, `adposix range show`,
replication, the web port, venv and repo (the last three only where the web
admin is installed); exit 1 if the DC is not healthy.

`uninstall` stops and removes units, the container and network, the scripts,
the web service, `/opt/adctl`, `/var/lib/adctl/{repo,state}` — and **keeps**
`data_root`, `/etc/adctl` (answers + join password), the DC image and the
`adctl` binary. `adctl install --answers-file /etc/adctl/answers.toml` then
reinstalls over the existing domain without provisioning. `--purge-data`
additionally deletes `data_root`, `/etc/samba-dc`, `/etc/adctl` and the
binary; it requires the realm typed at the prompt or `--confirm-realm REALM`,
and refuses on a mismatch.

## Testing the installer

Unit tests (`cd admin && cargo test -p adctl`): answer validation, template
rendering identical to Ansible's output (golden files), generated YAML,
password-file permissions, no secrets in the command history. `cargo fmt`
and `cargo clippy -D warnings` are clean.

End to end, **not** on the real network: a privileged systemd container
(Rocky 9 + podman, `--privileged --systemd=always`, its own
`/var/lib/containers` volume, `/srv/samba-dc` on an ext4 bind mount) runs
nested rootful Podman; inside it `adctl install --answers-file …
--network-driver bridge` built the pinned image, provisioned
`TEST.ADCTL.EXAMPLE`, seeded, installed the venv and the web admin. Verified
there: `dc-health` ready, `samba-tool domain info`, the adposix range, the
`linux-identity-admins` group with the created admin, the join delegation ACE,
`curl` login to the web app as that admin (role `admin`, `/api/v1/dcs`
healthy, a policy preview job through the venv), `adctl status`, a re-run
with no `changed` lines, `uninstall` keeping the data, a reinstall that
detected the domain and did not re-provision, a refused install with a
different realm, and `--purge-data` with wrong and right confirmations.
Nested-podman note: the nested host's default Podman subnet had to be moved
away from the outer `10.88.0.0/16` (containers.conf `default_subnet`), or
`podman build` inside it cannot resolve the Debian mirrors.

**Debian-family host and `--join` (2026-12-03).** Two nested systemd hosts on
one outer Podman network `10.77.0.0/24` (egress for apt/dnf/pip, isolated from
the LAN): `localhost/adctl-nested:debian13` (Debian 13, podman 5.4.2) as the
first DC with the web admin, `localhost/adctl-nested:rocky9` (podman 5.8.2) as
the second DC, each with its own `/var/lib/containers` volume and an ext4
bind mount for `/srv/samba-dc`; the pinned DC image was `podman save | podman
load`ed into both to skip the build. Both used the default **macvlan** driver
on the nested host's `eth0` (DC IPs `10.77.0.10/.11`, forwarder `10.77.0.1`),
`skip_time_check`, passwords via `--password-stdin`.

- Debian run: preflight detected `Debian GNU/Linux 13 (trixie) (Debian
  family, apt)`, installed `git python3-venv iputils-arping openssh-client`,
  found `python3.13`, provisioned `TEST.ADCTL.EXAMPLE`, seeded the range,
  groups, join account and `webadmin`, built the venv (ansible-core 2.22.1 +
  collections), the repo/inventory and the web admin. Verified: `dc-health`
  ready, `samba-tool domain info`, `adposix range show` (`uid 200000-299999
  next 200001`), `webadmin` in `linux-identity-admins` with uid 200000, `curl`
  login as `webadmin` → role `admin`, `/api/v1/dcs` healthy with replication
  ok and 7 FSMO roles, `/api/v1/hosts` shows the DC row as `dc_healthy`
  (probe `dc-health samba-dc`), `/login` sets the pre-session token,
  `adctl status` rc 0, a re-run with 0 `changed` lines.
- Bugs found and fixed by these runs: (1) the web admin failed to start on a
  minimal Debian host with a bare `No such file or directory` because the
  OpenSSH client was not installed — preflight now installs it and
  `adctl-server` names `ssh-keygen` in the error; (2) `--join`/`--dc-only`
  did not install `/usr/local/sbin/adctl`, so the advertised `adctl status`
  was not available on the second DC; (3) `adctl status` on a DC-only host
  reported `FAIL venv` / `FAIL repo`; (4) the install summary printed an
  empty "Domain info" heading when `samba-tool domain info` was not yet
  answering right after the join (now says so).
- Test-environment notes, not adctl bugs: the nested Debian image needs
  `dbus` for crun's systemd cgroup manager (`crun: cannot open sd-bus`), and a
  stale `/usr/local/sbin/adctl` shadows a newer binary copied elsewhere on
  `PATH` (run the new one by absolute path).
- Not run: `samba-dc-sysvol-sync` between the two nested hosts (needs SSH
  between DC hosts), backups on the nested DCs, `uninstall` on the Debian host.
