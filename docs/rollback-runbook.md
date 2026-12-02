# Rollback runbook

## Linux host: back to local authentication

Triggers: users can't log in, sudo broken, SSSD instability.

1. Log in as the **break-glass** user (local password or key), or use the console.
2. Stop the effect of AD on PAM/NSS:
   - RHEL family: `authselect select <profile recorded before migration> --force`
     (usually `minimal` or `local`), then `authselect current` to confirm.
   - Debian family: `pam-auth-update --disable sss` and set `passwd/group/shadow:
     files` in `/etc/nsswitch.conf`.
3. `systemctl disable --now sssd`.
4. Remove AD-derived sudo rules: `rm /etc/sudoers.d/50-ad-access-policy`, then
   `visudo -c`.
5. Restore local accounts that were locked during migration: `usermod -U <user>`.
6. File ownership: replay the undo file from the migration
   (`/root/chown-undo-*.tsv`: `while IFS=$'\t' read p u g; do chown -h "$u:$g" "$p"; done < file`).
7. Move the host out of the inventory groups (otherwise the next Ansible run
   re-applies AD).
8. Optional: `adcli delete-computer --domain=ad.example.com` and remove its DNS node.

Verify: local login + sudo work, `getent passwd <ad-user>` returns nothing,
services run.

## Policy change rollback

`git revert <commit>` on `access_policy.yml`, then run the playbook. Sudoers is
validated with `visudo`, so a bad rule never gets installed. If a change locked
users out, use break-glass and re-run Ansible from the control node.

## DC image/upgrade rollback

DC1 and DC2 are upgraded one at a time ([image.md](image.md)). If the upgraded
DC misbehaves:
1. Set `dc_image` back to the previous digest, run the DC playbook for that
   host, `systemctl restart samba-dc`.
2. If the database was schema-upgraded or damaged, **don't** reuse its volume
   with the old image. Demote it, wipe it and re-join it from the healthy DC
   ([backup-restore.md](backup-restore.md#single-dc-loss)).

## Whole pilot rollback

AD is additive until hosts are migrated. Pilot rollback = roll back each
migrated host (above), point OPNsense forwarders away, stop the DCs, and keep
the last verified backup bundle.
