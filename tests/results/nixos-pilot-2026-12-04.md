# NixOS client pilot — 2026-12-04

First boot of the native module `nixos/samba-ad-client.nix`. VM `adnix-client`
(NixOS **25.11.11278.b77b3de87756**, 2 vCPU / 2 GiB, 20 GiB qcow2 in pool
`VMs`, network `vlan11`, DHCP → **10.0.11.32**) joined the existing pilot
domain `ADPILOT.INTERNAL` (DCs 10.0.11.3/.4) next to the Ansible-managed
`adpilot-rocky` (10.0.11.5) and `adpilot-ubuntu` (10.0.11.6). Policy: the
pilot DC's `access_policy.yml` exported with
`ansible/playbooks/export-nixos-policy.yml -e nixos_groups=production` →
`nixos/policy/adpilot-production.json` (byte-identical to the example
`production.json`). The join account is the pilot's `svc-linux-join`
(delegated on `OU=Linux,OU=Computers`); the computer object landed there.

## How the VM was made (no root on the PC)

`nix-build nixos/pilot/image.nix -A image` as the unprivileged libvirt user
`mc` (`make-disk-image.nix`: qcow2, legacy partition table, ext4 label
`nixos`, `boot.growPartition`); 1.7 GB image uploaded with `virsh
vol-create-as/vol-upload`, resized to 20 GiB, domain defined from the pilot
XML template without a seed ISO. Configuration `nixos/pilot/configuration.nix`:
DHCP with `networking.nameservers = [10.0.11.3 10.0.11.4]` (dhcpcd `nohook
resolv.conf`), sshd, root/breakglass SSH keys, `app.service` placeholder (the
target of the policy's sudo rule), and the module. Updates with
`nixos/pilot/deploy.sh` (`nixos-rebuild switch --target-host root@10.0.11.32`
run on the PC, controller key via agent forwarding).

**Join password at run time:** `scp`'d after first boot into
`/var/lib/samba-ad-join/password` (0600 root, 21 bytes), then `systemctl
start samba-ad-join`; the file was deleted before the reboot test. Nothing
secret in the image or the store (`nix-store -qR /run/current-system | xargs
grep -lF <password>` → 0 paths).

## Verification (`nixos/pilot/verify.sh`; logs `tests/results/k8s-pilot-nix-verify-{1,2,3}.log`: **24 PASS, 0 FAIL** after the fixes below)

| Check | Result | Evidence |
|---|---|---|
| System state | PASS | `systemctl is-system-running` = `running`, 0 failed units |
| Join through the module's unit | PASS | `samba-ad-join.service` (`ConditionPathExists=!/etc/krb5.keytab` + password file) `Finished` once; keytab 0600 with `ADNIX-CLIENT$`, `host/…`, `RestrictedKrbHost/…`; `adcli testjoin` → `Successfully validated join`; computer `CN=ADNIX-CLIENT,OU=Linux,OU=Computers,DC=adpilot,DC=internal`, `dNSHostName adnix-client.adpilot.internal` (checked on the DC) |
| `id` identical to the other pilot clients | PASS ×3 | alice `uid=200001 gid=200000 groups 200000,200004,200005`, bob `200002 … 200007`, carol `200003 … 200006` — same on NixOS, Rocky 9, Ubuntu 20.04 |
| Allowed AD user SSH login + home | PASS | carol: password login, `/home/carol` **700 carol:linux-users** created on first login, `$SHELL=/run/current-system/sw/bin/bash` (shell_fallback) |
| Unauthorized user denied | PASS | erin (no login group): `pam_sss(sshd:account): Access denied for user erin: 6` — **after fix 1**; before it she logged in |
| Disabled account | PASS | frank: `Your account is disabled. Contact IT.` then denied (keyboard-interactive, pam_echo) |
| Unknown user | PASS | plain denial, no account-state text |
| sudo from policy (paths rewritten) | PASS ×3 | `/etc/sudoers`: `%linux-admins-production ALL=(ALL:ALL) ALL`; `%linux-app-writers ALL=(root) /run/current-system/sw/bin/systemctl restart app.service, … status app.service`. alice `sudo id -u` → 0; bob restarts `app.service` (rc 0, `Active: active (running)`), `sudo id` and `systemctl stop` refused; carol `may not run sudo`; `sudoers: files` in nsswitch |
| Managed directory ACLs (tmpfiles) | PASS ×3 | `/srv/app` `2770 root linux-app-writers`, `getfacl` byte-identical to adpilot-rocky (access + default ACL); bob (umask 077) creates dir+file → inherited `group:linux-app-readers:r-x`, `group:linux-app-writers:rwx`; carol reads but `touch` → `Permission denied`; `nobody` has no access |
| Break-glass unaffected | PASS ×2 | local `breakglass` (uid 1000, wheel, filtered from SSSD) logs in and `sudo id -u` → 0 with AD up **and with `sssd` stopped** (alice refused meanwhile) — **after fix 2** |
| Idempotent second activation | PASS ×2 | `nixos-rebuild switch` of the unchanged config: same system path `7av47cvk…`, no unit stopped/restarted, keytab mtime unchanged, join count unchanged; `dry-activate` reports nothing to restart |
| Reboot without the join password | PASS ×2 | `running`; sssd + `samba-ad-directories` + app active; join unit "skipped, unmet condition" (keytab present); alice resolves and logs in |

## Module bugs found on the booted system and fixed (`nixos/samba-ad-client.nix`)

1. **SSSD denial ignored** — NixOS' PAM stack has `account sufficient pam_sss.so`, so `simple_allow_groups` was not enforced and erin logged in. Fix: `security.pam.services.*.sssdStrictAccess = true` (`[default=bad success=ok user_unknown=ignore]`) on every service.
2. **Break-glass locked out when SSSD is down** — a consequence of 1 (pam_sss returns "authinfo unavailable", not "user unknown", for local users). Fix: `pam_localuser` line before `pam_sss` in the account phase (`[success=1 default=ignore]`), as the RHEL `sssd` authselect profile does.
3. **`security.krb5.enable` pulled `pam_krb5` + `pam_ccreds` into every stack** — a second AD login path bypassing the SSSD policy (`pam_krb5(sshd:auth)` and `pam_ccreds` lines in the journal). Fix: `security.pam.krb5.enable = false`.
4. **Directories in `systemd.tmpfiles.rules` failed at boot** — `systemd-tmpfiles-setup` runs before SSSD can resolve `linux-app-writers`. Fix: generated tmpfiles.d file applied by `samba-ad-directories.service` after SSSD, waiting for the groups (first version also lacked `getent` in `PATH`).
5. **AD `loginShell = /bin/bash` does not exist on NixOS** → `shell_fallback`/`allowed_shells`.
6. **`sssd.service` failed on an unjoined host** (no keytab → degraded system) → `ConditionPathExists=/etc/krb5.keytab`; the join unit restarts SSSD and starts the directories unit.
7. **Login messages** were not implemented for NixOS → ported: `pam_echo` after `pam_sss` (`perm_denied=ok`), `KbdInteractiveAuthentication yes`, `pam_account_expired_message`, same defaults as `login_messages.yml`, `loginMessages.*` options.
8. Join unit: `RemainAfterExit` dropped, `--host-fqdn`, escaped `--domain-ou`, `ConditionPathExists` on the password file, ordering after `time-sync.target`.

`nixos/test/eval.nix -A checks` now asserts all of the above (17 checks, all
`true` on nixpkgs 25.11); `-A system` instantiates.

## Not done

- sops-nix/agenix integration for the join password (documented; the pilot used scp + `systemctl start`).
- Propagation/revocation timing on NixOS (SSSD behaviour is unchanged; measured on Rocky in the VM pilot).
- SELinux/AppArmor: NixOS ships neither by default; nothing to test.
