# Container privileges (measured)

Tested on Rocky Linux 9 (kernel 5.14), Podman 5.8.2, ext4, with the image from
[image.md](image.md). Samba stores Windows ACLs in `security.NTACL` extended
attributes and uses POSIX ACLs on SYSVOL. Writing `security.*` xattrs (other
than `security.capability`/SELinux) requires `CAP_SYS_ADMIN` **in the initial
user namespace**.

| Configuration | Provision | Run: LDAP/Kerberos/DNS | Run: SYSVOL / GPO ACL writes (`ntacl sysvolreset`) |
|---|---|---|---|
| Rootful, default caps, no `SYS_ADMIN` | **fails**: entrypoint storage check, `cannot set security.* xattrs` | works | **fails**: `NT_STATUS_ACCESS_DENIED` |
| Rootful, `--cap-drop ALL` + minimal list + `SYS_ADMIN` | works | works | works |
| User namespace (`--uidmap`/`--userns=auto`, i.e. what rootless implies) + `SYS_ADMIN` | **fails**: storage check (`security.*` not settable in a child userns) | n/a | n/a |
| `--privileged` | not used, not needed | | |

**Decision:** rootful Podman with exactly these capabilities:

```
--cap-drop ALL
--cap-add CHOWN,DAC_OVERRIDE,FOWNER,FSETID,KILL,SETGID,SETUID,SETPCAP,NET_BIND_SERVICE,SYS_CHROOT,SYS_ADMIN
--security-opt no-new-privileges
```

Compared with Podman's default set this drops `SETFCAP`. `SYS_TIME`,
`NET_ADMIN` and `NET_RAW` are never present. Test A02 confirms that `date -s`
inside the container is refused.

**Rootless:** not supported. It would need Samba's `xattr_tdb`/`posix:eadb`
ACL store, which upstream documents for test environments only.

**SELinux:** the volumes use `:Z` (private `container_file_t` label). No SELinux
policy changes or `label=disable` are needed for the DC on an enforcing host.
⚠ The lab host used for these measurements does not run SELinux. Repeat
A02/A07 on an enforcing host during the pilot.

## Storage requirements

The data directory must support `user.*` and `security.*` xattrs and POSIX
ACLs. ext4, xfs and btrfs do. NFS, SMB/CIFS, most FUSE and CephFS do not (or
only partially). Both the entrypoint (`provision`/`join`/`restore`) and the
`samba_dc_podman` role probe this before use, and so does the Kubernetes
`storage-check` init container.

### State directory mode (SYSVOL)

The state directory (`<data_root>/state`, bind-mounted as `/var/lib/samba`;
the PVC `subPath` `state` on Kubernetes) must be **0755**, like upstream
`/var/lib/samba`. Samba serves the `sysvol` and `netlogon` shares by switching
to the requesting user's uid, so a 0700 directory makes every non-root
principal — ordinary domain users and computer accounts — fail with
`NT_STATUS_ACCESS_DENIED`; only the domain `Administrator` (mapped to uid 0)
still reads it, and Windows Group Policy breaks (event 1058, `gpt.ini`). This
is exactly what the first real-machine pilot hit (`docs/acceptance-results.md`).
`state/private/` stays **0700** (Samba enforces it); `data_root`, `etc/` and
`backup/` stay 0700. The role and `adctl install` create/repair the mode, the
entrypoint fixes it on `run` with a `WARNING` log line, `adctl status` reports
it (`state dir mode`), and acceptance tests A09/C05 cover it.

Never set `acl_xattr:ignore system acls = yes` in `smb.conf`: it makes
`samba-tool ntacl sysvolreset` stop writing the POSIX ACLs the kernel checks,
so the DC itself can no longer grant `Authenticated Users` read access to
SYSVOL. Nothing in this repository writes that option; C05 asserts it is
absent on every DC.

## Time

The container has no `CAP_SYS_TIME`. `chronyd -x` runs inside **only** to serve
NTP (with `ntpsigndsocket` for MS-SNTP signed replies, which Windows members
expect from DCs); it never adjusts the clock. The host keeps time with its own
chrony, which the role enforces.
