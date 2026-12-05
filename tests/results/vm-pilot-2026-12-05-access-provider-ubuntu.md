# VM pilot 2026-12-05: SSSD `access_provider = ad`, Ubuntu 24.04 and 26.04 clients

Pilot `ADPILOT.INTERNAL` (`adpilot-dc1` 10.0.11.7 / DC 10.0.11.3, `adpilot-dc2`
10.0.11.8 / 10.0.11.4). Clients: `adpilot-rocky` 10.0.11.5 (Rocky 9.9, SELinux
enforcing), `adpilot-ubuntu` 10.0.11.6 (20.04), `adpilot-suse` 10.0.11.33
(Leap 15.6), `adnix-client` 10.0.11.32 (NixOS 25.11), and the two new VMs
`adpilot-u24` 10.0.11.35 (Ubuntu 24.04.5, SSSD 2.9.4, OpenSSH 9.6) and
`adpilot-u26` 10.0.11.36 (Ubuntu 26.04.1, SSSD 2.12.0, OpenSSH 10.2).
Design and reasons: `docs/linux-clients.md#access-provider`.

## 0. Why: the measurement that started this

Lab, `access_provider = simple`, client3 (Rocky 9, SSSD 2.9.9): `dave`
disabled in AD still logged in with an SSH **public key** (`KEYLOGIN-OK`),
because only the KDC (password authentication) checked the account. With
`access_provider = ad` the PAM account phase checks `userAccountControl` /
`accountExpires` and the `ad_access_filter`; lab test B13 now proves the key
login is refused (`tests/results/20261204T202536Z-only.md`).

## 1. Pilot DC upgrade and the new clients

| Step | Result |
|---|---|
| `adctl install --answers-file … --password-stdin` re-run on dc1 (×3 as the role was fixed), `--join` on dc2 | ansible tree updated (`roles/sssd_client/files/ad-access-filter.py`, templates, `local_breakglass`), `/usr/local/sbin/adctl` replaced, `adctl.service` restarted; dc2 binary replaced, `dc-health ready` (`vm-pilot-adctl-upgrade-20261204{c,d,e}-dc1.log`, `…c-dc2.log`, `…20261205a-dc1.log`) |
| `adpilot-u24` onboarding (web API `POST /api/v1/onboard`, key auth, group `production`) | preflight ok (SRV, time, ports), join job **failed twice** on the fresh roles (break-glass uid 990 taken by `fwupd-refresh`; then `set_fact` with `omit`), third run `ok=67 changed=25 failed=0` (`vm-pilot-onboard-u24.log`) |
| `adpilot-u26` onboarding | first try `ok=67 changed=25 failed=0` (`vm-pilot-onboard-u26.log`) |
| `Policy → Apply` on every host (switch rocky/ubuntu/suse from `simple` to `ad`, socket-unit fix) | rocky/suse/ubuntu `changed=7`, u24/u26 `changed=1` (`vm-pilot-policy-apply-ad-provider.log`) |
| second apply | **`changed=0` on all five hosts** (`vm-pilot-policy-apply-ad-provider-rerun.log`) |

Role fixes the two Ubuntu releases needed (`docs/linux-clients.md#ubuntu-24-26`):
break-glass uid fallback (uid 990 is `fwupd-refresh` on 24.04, gid 990 is
`render` on 26.04 → `breakglass` gets 999), and the socket-activated SSSD
responder units (`sssd-nss/pam/pam-priv/pac.socket`) that fail at boot next
to `services = nss, pam` on Debian 13 / Ubuntu 24.04 / 26.04 are disabled by
the role. Not a role problem but documented: Ubuntu 26.04's own AppArmor
profile `who` denies `/etc/passwd` and `/etc/nsswitch.conf` at every SSH login.

## 2. Access-provider login matrix, per client

Each table: `tests/vm-pilot/access_matrix.sh <ip>` (password login over a pty
with the user's password file; key login with a test key authorized for
dave/erin/gina/hank). `alice` is in `linux-login-production`, `erin` in no
login group, `gina` only in `linux-login-nested` (nested in
`linux-login-all`), `hank` in `linux-login-all` with `accountExpires`
2020-01-01, `dave` in `linux-login-all` and disabled during the test.
Expected: allow for alice/gina/dave-enabled, deny for everything else.
Raw file: `vm-pilot-access-matrix-all.md`.

### adpilot-rocky (Rocky Linux 9.9 (Blue Onyx); SSSD 2.9.9; OpenSSH_9.9p1; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.5: Permission denied (publickey,gssapi-keyex,gssapi-with-mic,keyboard-interac |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.5: Permission denied (publickey,gssapi-keyex,gssapi-with-mic,keyboard-interac |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.5: Permission denied (publickey,gssapi-keyex,gssapi-with-mic,keyboard-interac |
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)

### adpilot-ubuntu-20.04 (Ubuntu 20.04.6 LTS; SSSD 2.2.3; OpenSSH_8.2p1 Ubuntu-4ubuntu0.13; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.6: Permission denied (publickey,keyboard-interactive). |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.6: Permission denied (publickey,keyboard-interactive). |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.6: Permission denied (publickey,keyboard-interactive). |
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)

### adpilot-suse (openSUSE Leap 15.6; SSSD 2.10.2; OpenSSH_9.6p1; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.33: Permission denied (publickey,keyboard-interactive). |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.33: Permission denied (publickey,keyboard-interactive). |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.33: Permission denied (publickey,keyboard-interactive). |
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)

### adpilot-u24 (Ubuntu 24.04.5 LTS; SSSD 2.9.4; OpenSSH_9.6p1 Ubuntu-3ubuntu13.20; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.35: Permission denied (publickey,keyboard-interactive). |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.35: Permission denied (publickey,keyboard-interactive). |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.35: Permission denied (publickey,keyboard-interactive). |
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)

### adpilot-u26 (Ubuntu 26.04.1 LTS; SSSD 2.12.0; OpenSSH_10.2p1 Ubuntu-2ubuntu3.8; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.36: Permission denied (publickey,keyboard-interactive). |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.36: Permission denied (publickey,keyboard-interactive). |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.36: Permission denied (publickey,keyboard-interactive). |
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)

### adnix-client (NixOS 25.11), after the revocation settings (NixOS 25.11 (Xantusia); SSSD 2.13.0; OpenSSH_10.3p1; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.32's password:  |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.32's password:  |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.32's password:  |
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)

First run on adnix-client (before the revocation settings were added to the NixOS module): every row as above except `| dave | key | DISABLED | **allow** | LOGIN-OK |` — the NixOS `sssd.conf` lacked the role's `pac_lifetime = 5`, `pam_id_timeout = 5` and `pam_initgroups_scheme = always`, so the account check used a stale cached entry. Ported to the module (`revocationWindow`), redeployed, re-run: refused.

Summary: **6 clients × 12 login cases, all as expected** (allow: alice, gina via nested group, dave enabled, with password and key; deny: erin, hank expired, dave disabled, with password and key). Server side on every client: `pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)` / `… hank: 13 (User account has expired)`.


## 3. Client checks on adpilot-u24 and adpilot-u26

`tests/vm-pilot/client_checks.sh <ip> 10.0.11.5`:

Both hosts, final run after the role fixes (`vm-pilot-u24-u26-final2-20261205.log`): **21 ok, 0 FAIL** each.

| Check | adpilot-u24 (24.04.5, SSSD 2.9.4, OpenSSH 9.6) | adpilot-u26 (26.04.1, SSSD 2.12.0, OpenSSH 10.2) |
|---|---|---|
| `adcli testjoin` | validated | validated |
| uid/gid/groups of alice, dave vs adpilot-rocky | identical (`200001/200000`, `200004/200000`) | identical |
| login alice (login-production), dave (login-all); erin (no login group) | allowed, allowed; refused | same |
| home created at first login | `700 alice:linux-users /home/alice` (was 750 with the stock `mkhomedir` profile → `ad-mkhomedir`, `umask=0077`; Ubuntu 20.04: 755 → 700) | `700` |
| sudo | alice `ALL` → uid 0; bob only the two `systemctl … app.service` commands, `sudo id` refused; carol no rule | same |
| `/srv/app` access + default ACLs, inheritance with umask 077 | writers rwx / readers r-x on dir and new file; carol reads, cannot write; dave denied | same |
| disabled frank (password) | *Your account is disabled. Contact IT.*, refused | same |
| AppArmor | 24 profiles enforcing, **0 denials** | 103 profiles enforcing; denials only from Ubuntu's own `who` profile (`/etc/passwd`, `/etc/nsswitch.conf` at each login) |
| failed systemd units | none (socket units of the responders disabled by the role) | none |
| `sssd`, `ad-access-filter.timer`, filter with the DNs, `sssctl config-check` | active, active, present, 0 issues | same |
| nsswitch `files sss`, `sudoers: files`; `pam_echo` step; sshd keyboard-interactive | yes | yes |
| break-glass local user | uid 999 (990 taken by `fwupd-refresh`) | uid 999 |
| re-run of the policy | `changed=0` (`vm-pilot-policy-apply-pam-fix-2.log`) | `changed=0` |
| **revoke-now** job | cache + group invalidated, sessions ended | same |

Role fixes found by these two releases, all in `docs/linux-clients.md#ubuntu-24-26`: break-glass uid fallback, SSSD responder socket units, `ad-mkhomedir`, and `pam-auth-update`'s silent refusal (`Local modifications`) caused by the earlier `ad-sss` profile line `success=end … default=1` (its change detection copes with one numeric jump per line) → `success=done` + a one-time `--force` regeneration; without that fix no profile change was applied on any Debian-family host any more.


## 4. Revoke now, revocation timing, OU-move safety

| Check | Result |
|---|---|
| **Revoke now** for `dave` (pilot API `POST /api/v1/users/dave/revoke-now`, groups `linux-login-all`, end sessions) | job `20261205T002737Z-661876` succeeded: replicated to dc2, `sss_cache` user + group and `loginctl terminate-user` on every Linux host incl. the new ones (`REVOKE-NOW adpilot-u24/-u26: SSSD cache invalidated for user dave and groups linux-login-all`), recap rocky/suse/ubuntu/u24/u26 `failed=0` (`vm-pilot-u24-u26-checks-20261205.log`) |
| Revocation bound (`tests/vm-pilot/revoke_measure.sh`, 10 add + 10 remove trials per host, dave **idle**) on u24 and u26 with the `ad` provider | **0–1 s in all 40 trials** (u24: 0 s ×20, 1 s ×…; see log) — unchanged against the 0–1 s measured with `simple` on Rocky/Ubuntu 20.04 |
| Same with dave keeping an **SSH session open** on both hosts | **0–1 s in all 40 trials** (`pam_initgroups_scheme = always`, `pac_lifetime = 5`) |
| OU-move safety on the pilot (`tests/vm-pilot/ou_move_login_group.sh`) | `linux-login-production` moved through adctl to a new `OU=AccessTest…` and back (`vm-pilot-u24-u26-final2-20261205.log`): each move answered `policy re-apply job … started for adpilot-rocky, adpilot-ubuntu, adpilot-suse, adpilot-u24, adpilot-u26 (linux-login-production: its DN is in their ad_access_filter)`; both jobs **succeeded after 40 s** (`changed=2` per host: filter snippet + sssd restart); u24/u26 filters held `CN=linux-login-production,OU=AccessTest…` after the move and `…,CN=Users,…` after the move back; alice logged in to both before, after the move and after the move back; audit has 4 `job.policy_apply` entries with `login group DN changed`. Same evidence in the lab (`lab-ou-move-login-group-20261205.log`). Between the move and the end of the job (~40 s here) members of the group are refused on the affected hosts; a move made outside adctl is picked up by `ad-access-filter.timer` within an hour |


## 5. NixOS (adnix-client)

| Check | Result |
|---|---|
| `nix-instantiate --eval --strict nixos/test/eval.nix -A checks` (on the PC) | all 20 true (new: `sssdAdFilter`, `sssdFilterEnvFile`, `accessFilterUnit`, `sssdSimpleProvider`); `-A system` instantiates |
| `nixos/pilot/deploy.sh switch` to adnix-client | first switch failed closed as designed: the helper path was a build-host path (`toString` of a path), the oneshot exited 2, `sssd.service` (`Requires=` it, `AssertPathExists=` the env file) did **not** start; fixed (`"${accessFilterTool}"` → store path), second switch: `samba-ad-access-filter.service` wrote `/var/lib/samba-ad-client/access-filter.env` (`AD_ACCESS_FILTER=DOM:adpilot.internal:(|(memberOf:1.2.840.113556.1.4.1941:=CN=linux-login-all,…)(…linux-login-production…))`), `sssd.service` started with `ad_access_filter` substituted into `/var/lib/sssd/sssd.conf`, timer next run +1 h (`nixos-pilot-access-provider-deploy.log`) |
| Login matrix | see section 2 |
| `nixos/pilot/verify.sh` | `nixos-pilot-verify-20261205.log`: **23 PASS, 1 FAIL** — the one failure was the test's assumption that `frank` is permanently disabled (other pilot checks had re-enabled him); `verify.sh` now disables/enables him itself and the `login` section passes 4/4 (`nixos-pilot-verify-login-20261205.log`). Everything else passed: system running, join, identical identities, sudo, ACL inheritance, break-glass with SSSD stopped, idempotent switch, reboot |


## 6. Lab

| Check | Result |
|---|---|
| Lab clients recreated from images that now carry `openldap-clients`/`ldap-utils` + the GSSAPI SASL plugin, re-joined by the playbook; role default `sssd_access_provider: ad` | client1/client3 (Rocky 9, SSSD 2.9.9), client2 (Debian 13, SSSD 2.10.1): `access_provider = ad`, `/etc/sssd/conf.d/50-ad-access-filter.conf` with both login groups' DNs, `ad-access-filter.timer` active (first run 10 min after boot: `unchanged`); third run `changed=0` on all three (`/tmp` logs, `lab-ansible-socket-fix-20261205.log`) |
| Bug found on the way | Debian's `ldapsearch -Y GSSAPI` asked for the wrong service principal (reverse-DNS canonicalisation) → `-N`; SSSD rejected the bare filter because of the colons in the matching-rule OID (`Keyword in filter … did not match expected format`, then `No filter set. Access is denied`) → `DOM:<domain>:` prefix |
| `tests/lab/access-matrix.sh` client1→client3 and client3→client2 | allow: alice (client2), gina (nested), dave enabled, both methods; deny: erin, hank (expired), dave disabled, both methods; alice→client3 (staging) denied by policy |
| `tests/acceptance.sh only t_key_login_states t_nested_group` (`20261204T202536Z-only.md`) | **B13 PASS**: dave disabled → key login refused on Rocky 9 and Debian 13 (`pam_sss(sshd:account): Access denied for user dave: 6`), password login shows *Your account is disabled. Contact IT.*; hank (expired) refused by key and password (*Permission denied. Server message: Your account has expired. Contact IT.*); erin refused by key; dave re-enabled → key login works. **B14 PASS**: gina (only in `linux-login-nested` ⊂ `linux-login-all`) logs in with password and key on both distros, `id gina` lists `linux-login-all`; removing the nested group from `linux-login-all` refuses her at the next login, re-nesting re-allows |
| OU-move safety in the lab (`lab-ou-move-login-group-20261205.log`, adctl on the controller) | `linux-login-production` moved to `OU=Smoke Org …` through adctl → answer `policy re-apply job … started for client1, client2 (linux-login-production: its DN is in their ad_access_filter)`, job succeeded, client2's filter held the new DN, alice logged in to client2; moved back to `CN=Users` the same way → second job `succeeded after 76s`, filter back to the original DN, alice logs in |
| `tests/acceptance.sh all` | **27 passed, 1 failed (C03, re-run PASS), 1 not run (W01)** — `20261205T001921Z-all.md`, `20261205T002929Z-only.md`; after the PAM profile fix `only t_login_messages t_key_login_states t_nested_group t_idempotent`: 4/4 (`20261205T005514Z-only.md`); failover re-measured 19/20 then 20/20 OK (`failover-after-ad-provider*-20261205.log`, analysis in `docs/linux-clients.md#access-provider`) |
| `admin/tests/smoke.sh` | run stopped on request (the brief's smoke/UI/GUI runs were dropped in favour of the real machines); before the stop 253 checks passed, 0 failed, including the new ones: the preview/apply job with the `ad` provider ("client3 sssd carries the new login group … (access_provider=ad)"), the login-group move with the automatic re-apply "limited to the hosts whose policy lists the group (client1, client2; not client3)" |
| `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace` | clean; core 43 (new: `login_group_hosts`, `login_groups_in_ou`), server 36, adctl 32, gui 14 |

