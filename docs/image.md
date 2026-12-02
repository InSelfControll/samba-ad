# DC image: provenance, pinning, updates

## Inputs (image/versions.env)

| Input | Value | Provenance |
|---|---|---|
| Base | `docker.io/library/debian:trixie-slim@sha256:ab3b3c8c…575d` | Docker Official Image, built by the Debian maintainers |
| Samba | `samba-ad-dc 2:4.22.11+dfsg-0+deb13u1` (+ `samba`, `samba-ad-provision`, `samba-dsdb-modules`, `python3-samba`, `winbind`, `smbclient`, same version) | Debian main; apt verifies the archive signatures |
| Kerberos | Heimdal (inside Samba) + `krb5-user 1.21.3-5+deb13u2` client tools | Debian |
| chrony | `4.6.1-3+deb13u2` | Debian |

Maintenance status: Debian 13 gets Debian Security Team support until about
mid-2028, then LTS until 2030. Samba 4.22 is in Debian stable; Samba security
fixes are backported via DSA.
Check `https://security-tracker.debian.org/tracker/source-package/samba` before
every bump.

`image/build.sh` builds `localhost/samba-ad-dc:<IMAGE_TAG>` and labels it with
the base digest. `apt-get install pkg=VERSION` fails if a pinned version is no
longer in the archive, so a build never silently picks up a different version.

## Publishing and referencing

1. Build, push to your registry, record the pushed digest:
   `podman push localhost/samba-ad-dc:4.22.11-deb13u1-r1 registry.example.com/infra/samba-ad-dc:4.22.11-deb13u1-r1 --digestfile /tmp/digest`
2. Optionally sign: `cosign sign registry.example.com/infra/samba-ad-dc@$(cat /tmp/digest)`.
3. Reference **by digest** everywhere: `dc_image` in Ansible (the role asserts
   `@sha256:`) and `images[].digest` in the Kubernetes overlays.

## Security update procedure

1. Watch DSA/DLA for `samba`, `heimdal`, `krb5`, `chrony` and the base image.
2. Bump `versions.env` (`IMAGE_TAG` revision `-rN`), rebuild, push, record the digest.
3. Run `tests/acceptance.sh all` against the lab with the new image.
4. Roll out one DC at a time (`serial: 1`). Change `dc_image`, run
   `playbooks/samba-dcs.yml`, then `systemctl restart samba-dc` on that host.
   Check `samba-tool drs showrepl` before moving to the next DC.
5. Never upgrade Samba across major versions on all DCs at once. Keep at least
   one DC on the previous version until replication is verified.

## What the image contains

- `/usr/local/sbin/dc-entrypoint`: `run` (default, never provisions), `provision`,
  `join`, `restore` (all three refuse non-empty volumes) and `backup`.
- `/usr/local/sbin/dc-setup`: runs `samba-tool` in-process with the password
  read from `/run/secrets/samba_admin_password`.
- `/usr/local/sbin/dc-health`: readiness probe (DNS, Kerberos, LDAP, SMB, `isSynchronized`).
- `/usr/local/sbin/adposix`: RFC2307 identity administration ([posix-identities.md](posix-identities.md)).
- Package-shipped `smb.conf`, `krb5.conf` and Samba state are deleted at build
  time, so nothing can be mistaken for a provisioned domain.
