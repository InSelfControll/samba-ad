# Podman deployment (Quadlets)

## Prerequisites per DC host

- A physical host separate from the other DC hosts. Rootful Podman ≥ 4.6
  (Quadlet with `HealthOnFailure`).
- Host time synced (chrony). The role enforces this.
- `/srv/samba-dc` on ext4/xfs/btrfs (xattrs + POSIX ACLs; the role probes this).
- A free, static LAN IP outside DHCP pools, reserved in OPNsense.
- The switch port accepts a second MAC address (macvlan).

## Files the role installs

| File | Source |
|---|---|
| `/etc/containers/systemd/samba-dc.network` | `podman/quadlet/samba-dc.network.j2` (macvlan, IP range = the DC IP only) |
| `/etc/containers/systemd/samba-dc.container` | `podman/quadlet/samba-dc.container.j2` |
| `/etc/systemd/system/samba-dc-backup.{service,timer}` | `podman/quadlet/` |
| `/etc/samba-dc/dc.env`, `backup.env` (0600, no secrets) | role templates |
| `/usr/local/sbin/samba-dc-provision`, `samba-dc-backup`, `samba-dc-sysvol-sync` | `podman/*.sh` |
| `dc_data_root/` (0700), `etc/` (0700), `backup/` (0700), **`state/` (0755)**, `/etc/samba-dc/` (0700) | role tasks |

`state/` is `/var/lib/samba` in the container and **must be 0755**: Samba reads
SYSVOL as the requesting user, and a 0700 directory denies Group Policy to every
non-root principal (the real-pilot bug; details in
[privileges.md](privileges.md#state-directory-mode-sysvol)). `state/private/`
stays 0700. The role sets the mode on every run, the entrypoint repairs it on
start (with a `WARNING` in the container log), and the bind mount works with a
0700 `dc_data_root` because mount sources are resolved by root.

## First DC (provision)

```bash
cd ansible
ansible-playbook -i inventories/prod/hosts.yml playbooks/samba-dcs.yml --limit dc1.ad.example.com
# on dc1's host, interactively (password is read from the TTY, stored only as a
# transient podman secret for the one-shot container, then deleted):
samba-dc-provision provision
systemctl start samba-dc.service
podman exec samba-dc dc-health
```

Then seed the identity model ([posix-identities.md](posix-identities.md)):

```bash
podman exec samba-dc adposix range set --uid 200000-299999 --gid 200000-299999   # after discovery
podman exec samba-dc adposix group ensure linux-users --description "Default POSIX primary group"
for g in linux-login-all linux-login-production linux-admins-production linux-app-readers linux-app-writers; do
  podman exec samba-dc adposix group ensure $g; done
```

Create the delegated join account `svc-linux-join` and delegate
"create/delete computer objects + full control on descendant computers" on
`OU=Linux,OU=Computers`. `tests/lab/lab.sh seed` shows the exact SDDL. In
production, do it in ADUC with the Delegation of Control wizard.

## Additional DC (join)

`dc_role: join` in the inventory. The host's `DC_RESOLVERS` must reach an
existing DC.

```bash
ansible-playbook ... playbooks/samba-dcs.yml --limit dc2.ad.example.com
samba-dc-provision join        # prompts for a Domain Admin password
systemctl start samba-dc.service
samba-dc-sysvol-sync            # on the PDC emulator host — see high-availability.md
```

## Normal operation

- `systemctl start|stop|restart samba-dc`. Every start recreates the container
  (`--replace --rm`) from the persistent volumes; identity lives only in
  `/srv/samba-dc`. Tests A07 and C (DC2 under systemd) verify this.
- The container's MAC address is fixed (`PodmanArgs=--mac-address=`,
  `dc_mac_address`, default `02:00` + the DC IPv4 in hex). Without it every
  start got a random MAC and LAN neighbours kept a stale ARP entry for the DC
  IP for up to ~45 s after a restart - clients saw the DC as unreachable and
  SSSD went offline (lab test C03; [linux-clients.md](linux-clients.md#dc-mac)).
- The unit has `ConditionPathExists=…/sam.ldb`: on an empty or wiped data
  directory it does not start at all, and the entrypoint refuses too (exit 64/65).
- Health is readiness only (`HealthOnFailure=none`). `Restart=on-failure`
  covers crashes, not slowness.
- Logs go to journald (`journalctl -u samba-dc`).
- Do not add `After=`/`Requires=` on anything that authenticates against AD
  (NFS with Kerberos, SSSD-backed mounts). The DC must start on its own.

## macvlan and the host

With macvlan, the Podman host itself cannot reach the DC's IP. Nothing in this
design needs that: backups and admin use `podman exec`. If the host must be a
domain client, add a macvlan shim interface on the host (`ip link add mvshim
link eth0 type macvlan mode bridge` + a /32 route to the DC IP) through your
host network configuration. Alternatively, point that host at the other DC.

## Placeholders to replace

See [discovery.md](discovery.md). The role fails if `dc_image` is not referenced
by digest, if the domain ends in `.local`, or if a DNS forwarder points at the
DC itself.
