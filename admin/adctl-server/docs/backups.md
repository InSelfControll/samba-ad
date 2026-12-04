# Backups and restore

A backup is `samba-tool domain backup offline` (Samba-supported,
lock-consistent while the DC runs) plus the deployment configuration, packed
and **encrypted to a public key** on the DC host. The matching **private key
never lives on a DC host**; without it, and the passphrase, no bundle can be
read — by an attacker or by you. A copy of the live database directory is not
a backup.

Until an encryption key is configured no backup can run: the *Run backup*
button is replaced by **Set up backups**, and `samba-dc-backup` exits with a
message pointing here instead of failing half-way.

## Set up backups

*Domain controllers → Backups* (administrators only). Everything is written
to the backup script's environment file (`/etc/samba-dc/backup.env` on an
`adctl install` host) and takes effect for the next run, scheduled or manual.

### Encryption key

Either:

- **Generate a backup key pair.** Enter a passphrase twice (at least 12
  characters; never logged). adctl generates an ed25519 certification key with
  a cv25519 encryption subkey in a temporary keyring in memory, imports only
  the **public** key into the host keyring (`GNUPGHOME`, by default
  `/etc/samba-dc/gnupg`), writes `GPG_RECIPIENT`, and offers the
  passphrase-protected **private key for download exactly once** (15 minutes).
  Save `adctl-backup-key-<realm>-<keyid>.asc` and the passphrase off-host: a
  password manager, a sealed envelope, offline media. The temporary keyring is
  removed; the download is audited (`backup.key_download`).
- **Use my own public key.** Paste an armored public key
  (`gpg --armor --export <keyid>`). adctl checks that it is a public key with a
  valid encryption subkey, imports it and shows the fingerprint.

Generating or importing a key replaces the recipient for *future* bundles;
older bundles still need the key they were encrypted to.

### Off-host copy

`[user@]host:/path` is an rsync-over-SSH target. adctl connects with **its own
SSH key** (shown on the page: add it to the target user's
`~/.ssh/authorized_keys`, ideally `command="rrsync -wo /path",restrict …` so
the key can only write into that directory — with `rrsync` the path in the
target is then relative to that directory, so use `user@host:/`) and pins the
target's host key on first use (`known_hosts` of adctl; the fingerprint is shown — verify it on the
target). **Test connection** copies an empty marker file the same way the
backup script will. Leave the field empty for **local only**: bundles stay in
`<data_root>/backup` and a persistent *Backups are not copied off-host*
warning stays on the page and the dashboard.

Retention on the target is the target's business (it has delete rights; the
DC host never deletes off-host bundles).

### Retention and schedule

*Keep N local bundles* prunes older local bundles after each run (1–365).
*Daily backup time* and *Run the backup every day* manage the systemd timer
`samba-dc-backup.timer`: the time is applied through a drop-in
(`samba-dc-backup.timer.d/adctl.conf`, randomised by up to 15 minutes) and the
timer is enabled or disabled. On hosts without that unit (the container lab)
the schedule controls are disabled.

## Run and check

**Run backup now** starts a job (`samba-dc-backup`); its output streams on the
job page. The Backups page shows the **last run** (ok/failed, time, bundle,
size, off-host copy result or *local only*), the newest bundle with its age
and the bundle list with checksums. **Verify newest bundle** runs a job that
checks the SHA-256 and that the bundle is an OpenPGP file encrypted to the
configured recipient's encryption key — proof that the right key was used,
not a restore.

The dashboard tile turns yellow when backups are not set up, local-only, or
older than two days.

## Test a restore

A restore test needs the **private key**, so it cannot run unattended on the
DC host. Do it on a schedule (monthly, and after every Samba upgrade) in an
isolated network with `samba-dc-restore-test` (installed by `adctl install`):

```
# on a host with podman and the DC image, NOT reachable from the production DCs
samba-dc-restore-test /path/to/samba-dc-dc1-<stamp>.tar.gpg /path/to/private-key.asc
# the passphrase is asked on the terminal (or piped on stdin)
```

It verifies the checksum, decrypts into a temporary directory, restores the
bundle as a new DC (`samba-dc-provision restore`, new server name) on an
`--internal` Podman network, waits for `dc-health`, prints the domain SID,
`samba-tool domain info`, the FSMO roles and the SRV records, confirms the
network is isolated, and destroys everything. The private key is imported
into a temporary keyring in memory and removed afterwards.

Never attach a restored DC to the production network while the production
domain is alive: it carries the same domain identity.

## Restore for real

See *Complete domain loss* in the repository's `docs/backup-restore.md`:
isolate, `samba-dc-provision restore <bundle> <NEWNAME>` with the newest
verified bundle, start, repoint DNS, join a second DC, expect machine-password
changes after the backup to require re-joins.
