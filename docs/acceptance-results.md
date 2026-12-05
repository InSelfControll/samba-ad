# Acceptance test results

Environment: single lab host (Rocky Linux 9, kernel 5.14, Podman 5.8.2, ext4,
no SELinux), Podman lab from `tests/lab/` on an `--internal` network. DC image
`samba-ad-dc:4.22.11-deb13u1-r1` for the runs up to 2026-12-03, `-r2` (SYSVOL
state-dir fix, see the last section) from 2026-12-04 (Samba 4.22.11, Debian 13). Clients: Rocky 9
(SSSD 2.9) ×2 and Debian 13 (SSSD 2.10) as systemd containers. DC1 is
`podman run`; DC2 is systemd-managed from the production Quadlet template.
Raw reports with evidence: `tests/results/*.md`.

## Final runs (2026-12-02)

1. Clean rebuild (`tests/run-all.sh`, report `20261202T15…-all.md`):
   **21 pass, 1 fail (B09), 1 not run (W01).** B09's root cause was a lab-script
   bug: `lab.sh up` (called by A07) regenerated the break-glass hash with a new
   salt, so Ansible correctly changed the password. Fixed.
2. Re-run after the fix (`…-phaseA.md`, `…-phaseB.md`, `…-phaseC.md`):
   A 8/8 + W01 not run; **B 9/10 (B05 failed, see open issue 1)**; C 4/4.
   B09 passed (3/3 hosts `changed=0`).

| ID | Requirement | Result |
|---|---|---|
| A01 | image pinned (version + base digest) | PASS |
| A02 | no `--privileged`, no `CAP_SYS_TIME`, `date -s` refused | PASS |
| A03 | AD SRV records (ldap, kerberos, kpasswd, gc, dc/pdc `_msdcs`) | PASS |
| A04 | passwords absent from logs, inspect, `/proc/*/cmdline`, provision logs, git | PASS |
| A05 | Linux joins (Rocky 9, Debian 13) + keytab 0600 | PASS |
| A06 | secure dynamic DNS registration (GSS-TSIG) | PASS |
| A07 | container recreation preserves domain identity/data | PASS |
| A08 | no re-provision on restart; empty volumes refuse to start | PASS |
| W01 | Windows join, RSAT, GPO | NOT RUN in the lab (no Windows host); **PASS on the VM pilot 2026-12-04** (join, RSAT GPO creation, GPO applied via either DC — last section) |
| B01 | identical UID/GID on two clients and in AD | PASS |
| B02 | allowed SSH logins succeed, unauthorized fail (9 cases) | PASS |
| B03 | home directories on first login | PASS |
| B04 | sudo allowed/denied; no Domain Admins rule | PASS |
| B05 | AD membership controls test directory; inheritance of group + ACL | PASS in clean run; **FAIL** in re-run (open issue 1) |
| B06 | membership removal within window | PASS (0 s, 6 s); a manual retry took 109 s (open issue 1) |
| B07 | disabled account denied online | PASS |
| B08 | disabled account offline | behaviour as documented: **allowed offline with cached creds**, denied after reconnect; break-glass works offline |
| B09 | re-running automation: no changes | PASS (after lab fix) |
| B10 | `adposix audit` clean; injected duplicate detected | PASS |
| C01 | directory + DNS replication | PASS |
| C02 | SYSVOL: none built in; PDC push sync with ACL verification | PASS |
| C03 | authentication with either DC stopped | PASS |
| C04 | Samba backup → GPG → off-host → isolated restore (SID, IDs, kinit, FSMO) | PASS |

Also verified outside the suite: 20 concurrent `adposix` allocations got
unique GIDs; `ansible-lint` clean; Quadlet units accepted by the Podman
generator; NixOS module evaluates and the system derivation instantiates
(nixpkgs 25.11); Kubernetes manifests pass strict schema validation (1.33).

## adctl tooling

2026-12-03, after the login-CSRF and join-probe work on the admin app and the
first end-to-end runs of the installer's Debian and `--join` paths.

| Test | Where | Result |
|---|---|---|
| `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test` (core 13 incl. connection-vars parsing, server incl. login-token sign/verify/expiry and probe-command tests, adctl, gui) | `admin/` | PASS |
| `admin/tests/smoke.sh` against the live lab (`10.0.11.14:8443`): auth incl. login CSRF (no/wrong/valid token, API form body `415`), users/groups, policy edit→preview→apply→revert, client4 join via podman, client4 SSH onboarding (non-root sudo user) → Servers API `joined` via `ssh onboard@10.0.11.2:22` with the role-installed sudo rule, `unreachable` while sshd is down, DCs/backup, audit hygiene | lab | PASS, 114/114 (two runs) |
| `cargo test -p adctl-gui --test live -- --ignored` (client library against the live server) | lab | PASS |
| `adctl install` on a nested **Debian 13** systemd host (apt path, macvlan, first DC + web admin): dc-health, domain info, adposix range, admin group, web login as the created admin, `adctl status`, idempotent re-run (0 changed) | nested | PASS after fixing the missing OpenSSH client |
| `adctl install --join` on a nested **Rocky 9** host against the Debian DC1 (macvlan across two nested hosts): join replicated, dc-health ready, `showrepl` `[ALL GOOD]` on both DCs, admin replicated, `adctl status` on DC2 shows replication; re-runs idempotent | nested | PASS after fixing binary install and status for DC-only hosts |
| `samba-dc-sysvol-sync` between the nested DC hosts, backups on nested DCs, uninstall on Debian | nested | not run |

The nested hosts, their volumes, the outer network and the data directories
were removed afterwards; logs: `tests/results/adctl-*.log`.

## Open issues before production

1. ~~**SSSD membership propagation timing.**~~ **Resolved 2026-12-04**: root
   causes were `pac_lifetime` (first login after a change served from the
   previous login's PAC), `pam_initgroups_scheme = no_session` (no refresh
   while the user has a session; 281–302 s measured on the pilot) and AD
   replication lag for clients bound to the other DC. One variable
   `sssd_revocation_window` now derives every cache timeout; adctl pushes its
   changes to all DCs and offers **Revoke now**. New sessions follow a change
   in 0–1 s on both pilot VMs (80 trials) and 0.3–0.7 s in the lab (88); bound
   documented in [linux-clients.md](linux-clients.md#revocation). B06 asserts
   it. Still true by design: open sessions keep their groups; offline hosts
   keep cached credentials.
2. ~~**Windows (W01)** not executed.~~ Done on the VM pilot (2026-12-03/04):
   join, RSAT, GPO applied via either DC after the SYSVOL state-dir fix;
   2026-12-04 also joined over WinRM (remote mode).
3. **SELinux enforcing** hosts: covered on the pilot for a client
   (adpilot-rocky, B02–B05, revocation and failover measurements) and the DC
   hosts (Rocky 9.9 enforcing). A02/A07 were not repeated on an enforcing DC
   host specifically.
4. **`samba_dc_podman` role** is linted and syntax-checked and its parts are
   exercised (Quadlet template under systemd, provision/backup/sync scripts),
   but the role wasn't run end to end. It would have installed packages and
   units on the lab host. (`adctl install` covers the same ground and has run
   on the pilot DCs repeatedly.)
5. **Real network:** two physical DC hosts, OPNsense conditional forwarding
   and firewall scans ([network-and-firewall.md](network-and-firewall.md))
   are untested; the pilot runs two DC VMs on one host.
6. **Kubernetes** manifests: see [kubernetes.md](kubernetes.md).
7. ~~`tests/acceptance.sh` B06 threshold~~ now derived from
   `sssd_revocation_window` (see 1); C03 logs in immediately after the SSSD
   restart with a 20 s limit (lab 20/20 and pilot 6/6 passed).
8. **macOS**: built, never run on a Mac ([macos-clients.md](macos-clients.md)).
9. **WinRM remote mode**: HTTPS/NTLM path verified on the pilot; HTTP-5985
   (message encryption) and Kerberos authentication to the machine were not
   exercised against a real Windows host.
10. **`adctl install` seeds no break-glass vault** (pilot created one by hand).

## Final combined run (2026-12-03, redesign + login messages, binaries rebuilt from HEAD)

- `admin/tests/smoke.sh`: 114 passed, 0 failed.
- `tests/acceptance.sh all`: 22 passed, **1 failed (C03)**, 1 not run (W01).
  The C03 failure: with DC1 stopped, **immediately after the test restarts
  SSSD**, bob's first login on client2 got `pam_sss … 4 (System error)`
  while SSSD hadn't failed over to DC2 yet. sshd then aborted with
  `pam_setcred(): Failure setting user credentials` ("Connection reset by
  peer"). C03 re-run twice right afterwards: **PASS 2/2**.
  Known issue: in the first seconds after an SSSD (re)start while the
  primary DC is down, a login can fail. Later logins succeed. Consider
  listing both DCs explicitly in `ad_server` (`sssd_ad_servers`) and testing
  `dns_resolver_timeout`/`ldap_network_timeout` on the pilot.

## adctl: group permissions, in-app help, tour video (2026-12-03)

Binaries rebuilt from the working tree (`cargo build --release -p adctl-server
-p adctl -p adctl-gui`; `adctl` 18.7 MB incl. the 3.6 MB tour video,
`adctl-server` 15.4 MB), service restarted.

| Check | Result |
|---|---|
| `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` | clean |
| `cargo test` (core 24 incl. 7 permissions tests and the per-group vs per-host cross-check; server 11 incl. docs rendering/anchors and media range tests; gui 14; adctl 25) | PASS |
| `admin/tests/smoke.sh` (now 155 checks: + permissions pages/API for admin and viewer, content of `linux-admins-production` (sudo ALL on client1/client2, nothing on client3, policy key), live cross-check against `/api/v1/policy`, `?q=` filter, 404s, help pages/anchors, contextual help links, video embed, `video/webm` + `Range` + session requirement, CSP `media-src`) | 155 passed, 0 failed (`tests/results/adctl-smoke-permissions-help.log`) |
| `cargo test -p adctl-gui --test live -- --ignored` (+ `/api/v1/permissions`, `/permissions/{group}`, 404) | PASS |
| `admin/tests/ui-shots.js` (15 admin + 7 viewer pages incl. `/permissions`, `/permissions/{group}`, `/help`, `/help/how-to`; desktop + phone, light + dark; live-filter check) | 104 screenshots, no overflow, no console errors, no failed requests, all phone targets ≥ 44 px; new renders in `admin/adctl-server/screenshots/` |
| GUI autopilot under Xvfb: new `09-permissions.png` | saved |
| Tour video: `admin/tests/tour-video.js` → `static/media/adctl-tour.webm` (VP9, 1280×720, 120 s, 3.6 MB), key frames checked at 4/20/36/52/62/78/92/104/112/120 s, captions readable | done; demo user, membership, client2 key and pinned host key removed |

Found and fixed on the way: the HTML onboarding form returned `400 form:
invalid type: string "staging", expected a sequence` when an inventory group
was ticked (repeated `groups` keys do not fit a `Vec` field under
`serde_urlencoded`; the handler now reads the form as pairs). Only the JSON
API path had been exercised before.

## Real-machine VM pilot (2026-12-03)

First run of the product on real VMs — libvirt/KVM on the user's main PC, network
`vlan11` (10.0.11.0/24), realm `ADPILOT.INTERNAL`. VMs: `adpilot-dc1` (Rocky 9.9,
DC @ .3, web admin), `adpilot-dc2` (Rocky 9.9, DC @ .4), `adpilot-win10`
(Windows 10), `adpilot-rocky` (Rocky 9.9, SELinux enforcing), `adpilot-ubuntu`
(Ubuntu 20.04). Full evidence: `tests/results/vm-pilot-2026-12-03.md`.

| Item | Result |
|---|---|
| `adctl install` first DC (macvlan, real LAN) | PASS — provision, dc-health, web login, `adctl status` all ok |
| `adctl install --join` second DC | PASS — replication `[ALL GOOD]` both ways, SYSVOL sync (after a fix) |
| W01 Windows: join + domain-user auth + DC failover | PASS — joined with delegated acct, `nltest`/`klist`/RDP login as `ADPILOT\pilotuser`, logon via dc2 when dc1 down |
| W01 Windows: **Group Policy application** | **FAIL on 2026-12-03, fixed and PASS on 2026-12-04** — root cause was the DC state dir created 0700 by the role/installer (SYSVOL is read as the requesting uid; only uid-0 Administrator passed). After the fix (image `-r2`, installer re-run) `gpupdate /force` applies `Pilot-Test-Banner` from either DC. See the last section. |
| Linux clients onboarded via adctl web app (Rocky 9, Ubuntu 20.04) | PASS after 6 role/installer fixes for Ubuntu 20.04 |
| B01–B04, B07, login messages on the real VMs | PASS — same uid/gid both hosts, unauthorized denied, sudo allowed/denied, home dirs, disabled-account message |
| SELinux enforcing (issue #3) | PASS — rocky enforcing, `ausearch -m avc` empty |
| Issue #1 SSSD propagation measured on real VMs | Grant ~0–1 s; **revoke 0–255 s** (one trial 255 s, others 0–1 s) with `entry_cache_timeout=300`. Revocation latency is real and unbounded within the cache window — do not promise a short revocation SLA. |

Bugs fixed in this pilot (committed): sysvol-sync remote quoting; adctl-core
2nd-host inventory insert; `ad_client_join` krb5.conf.d; `sssd_client` sssctl/-c,
sssd.conf mode, OpenSSH-version-aware keyboard-interactive, non-interactive
pam-auth-update; installer `ansible-core<2.19`. The Windows SYSVOL/GPO bug was
fixed on 2026-12-04 (last section). Still open: `adctl install` seeds no
break-glass vault.

## SYSVOL state-directory mode fix and regression tests (2026-12-04)

**Bug (found on the VM pilot, W01):** the `samba_dc_podman` role and
`adctl install` created `<data_root>/state` — `/var/lib/samba` in the
container — with mode **0700**, and the installer's preflight storage probe
re-applied 0700 on every run. Samba serves SYSVOL by switching to the
requesting user's uid, so every non-root principal (ordinary users, computer
accounts) got `NT_STATUS_ACCESS_DENIED` on `sysvol/<domain>/Policies/…/gpt.ini`
and Windows Group Policy failed (event 1058); only `Administrator` (uid 0)
worked. The lab used `mkdir -p` (0755) and never showed it. Upstream layout is
`/var/lib/samba` 0755 with `private/` 0700 (enforced by Samba). Reproduced
negatively on the lab: a live `chmod 0700` on dc1's state dir → bob
`NT_STATUS_ACCESS_DENIED`, Administrator fine; `chmod 0755` → fixed.

**Fix (defence in depth), image `localhost/samba-ad-dc:4.22.11-deb13u1-r2`**
(same pinned packages, new revision):

| Layer | Change |
|---|---|
| `samba_dc_podman` role | `state/` 0755 (own task, commented); `data_root`, `etc/`, `backup/`, `/etc/samba-dc` stay 0700 |
| `adctl install` | `install::data_dirs`: `state/` 0755, repairs an existing 0700 dir and reports `changed … mode 0700 -> 0755`; preflight probe only creates a missing dir, never re-modes; unit change on an existing DC now restarts `samba-dc.service` (`changed … restarted`) so an image bump applies; `adctl status` adds `state dir mode` |
| `dc-entrypoint run` | `ensure_state_modes`: chmod `$STATE` 0755 with a `WARNING` if others lack `x`; `private/` forced back to 0700 |
| Kubernetes | `storage-check` init container chmods the PVC subPath (`/var/lib/samba` 0755, `private` 0700) |
| Hygiene | nothing writes `acl_xattr:ignore system acls` (grep-clean; C05 asserts absence on every DC) |

**Regression tests:**

| Test | What | Result |
|---|---|---|
| adctl unit (`cargo test`): `data_dirs_create_state_0755_and_rest_0700`, `data_dirs_repair_0700_state_dir_on_rerun`, `storage_probe_never_remodes_an_existing_state_dir`, `ensure_dir_changed_creates_then_repairs_mode` | created/rendered mode 0755, repair reported, rest 0700, preflight never re-modes | PASS — adctl 29, core 25, server 14, gui 12; `cargo fmt --check` and `clippy --all-targets -D warnings` clean |
| A09 `t_state_dir_selfheal` | dc1 stopped, host state dir `chmod 0700`, dc1 started: `dc-health` ready, host dir back to 755, `private` 700, entrypoint `WARNING: /var/lib/samba was mode 700 …` logged | PASS |
| C05 `t_sysvol_access` | user `bob` (ticket from a password file via stdin; `smbclient --use-kerberos=required` from the other DC) and the machine account `CLIENT1$` (`kinit -k` on the Rocky client, smbclient now in the lab client images) list `ad.example.com/Policies` and fetch the Default Domain Policy `GPT.INI` on **dc1 and dc2**; `ignore system acls` absent; host dirs 755 | PASS |
| `tests/acceptance.sh all` (lab rolled to `-r2`: dc1 recreated, dc2 Quadlet re-rendered + restarted, clients rebuilt) | first run 23 pass / 2 fail / 1 not run (W01): C05 hit a transient `NT_STATUS_IO_TIMEOUT` to dc2 right after C04 (retry on TCP-level failure added; ACCESS_DENIED is never retried); B09 failed because the `sssd_client` role from the pilot fixes evaluated `sssd_dir_mode` *after* the directory task (0700↔0740 flip on Debian 13 every run) — reordered, lint clean. Re-run of B09 + C05: PASS; second full run (`tests/results/20261204T012441Z-all.md`): **25 passed, 0 failed, 1 not run (W01, covered by the pilot)** | PASS |
| `admin/tests/smoke.sh` (adctl-server rebuilt from this tree, `systemctl restart adctl`) | auth, users/groups, policy edit→preview→apply→revert, client4 join/onboarding, DCs/backup, audit hygiene | **161 passed, 0 failed** |

**Pilot re-verification (adpilot-dc1 10.0.11.7 / adpilot-dc2 10.0.11.8):**
image `-r2` loaded, `adctl install` re-run with the pilot answers files
(`tests/vm-pilot/answers/dc{1,2}.toml`; passwords from 0600 files only).
First re-run (`tests/results/vm-pilot-adctl-reinstall-r2-dc{1,2}.log`):
`changed /srv/samba-dc/state mode 0700 -> 0755`, Quadlet `Image=` →
`localhost/samba-ad-dc@sha256:0495e5d0…` (`-r2`), `changed samba-dc.service
restarted`, `dc-health ready (3s)`, provision/join skipped (never
re-provisioned), seed/venv/repo converged (repo commit of the updated role).
Second re-run (`…-rerun2-r2-dc{1,2}.log`): only `changed /usr/local/sbin/adctl`
(new build), `ok /srv/samba-dc/state mode 0755`, no restart — idempotent.
`adctl status` on both: `ok state dir mode … 0755`, `ok DC image …0495e5d0…`,
`drs showrepl --summary` `[ALL GOOD]`.

**Windows (W01) — PASS** (`tests/results/vm-pilot-win-gpo-r2.log`):
`gpupdate /force; gpresult /scope computer /r` on `ADPILOT-WIN10` → "Computer
Policy update has completed successfully", **Applied Group Policy Objects:
Pilot-Test-Banner**, applied from `dc2.adpilot.internal`. `samba-dc` stopped
on dc1 → applied from `dc2`; dc1 started, `samba-dc` stopped on dc2 → applied
from `dc1`; both started → `[ALL GOOD]` on both DCs.

## adctl: organization, OUs, teams, distribution lists, GPO links (2026-12-04)

| Check | Result |
|---|---|
| `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` | clean |
| `cargo test` | core 40 (new: RFC 4514 DN escaping/parsing, tree from a flat list, OU-name/mail/slug validation, policy rejecting distribution lists, `gPLink` parse/serialise round trip, inventory group variables), server 28 (new: error classification, GPO link views, OU pickers, tree markup escaping, team assembly), adctl 32 (new: optional inventory files seeded once, **server against a minimal installer layout**), gui 14 |
| `admin/tests/smoke.sh` (`tests/results/smoke-ou-teams-20261204.log`) | **376 passed, 0 failed**. New: OU tree/create/rename/re-parent/delete, non-empty and protected OUs refused, system containers refused, user/group created in an OU and in a "new OU inside it", distribution list (mail required/validated/unique, `groupType` 8, no gidNumber, invisible on Linux), list rejected in the policy (API and form), conversion both ways, single and bulk moves with identity unchanged (`kinit`, `id` on client1), HTML forms, viewer `403` everywhere, per-group `ad_computer_ou`, GPO link/flags/unlink with an unchanged SYSVOL checksum, team wizard and removal rules, **ProdApps**: `client4` joined into a new `OU=ProdApps…,OU=Linux,OU=Computers`, then (SSH onboarding) into `OU=ProdApps…,OU=Servers…` with the delegation applied automatically, then moved and still `adcli testjoin` OK |
| `admin/tests/ui-shots.js` | 186 screenshots (new pages: organization ×4, teams, team, team-new, 4 help pages, viewer groups/teams/organization; desktop + phone, light + dark): no overflow, no console errors, no failed requests, all phone targets ≥ 44 px; the tree collapses and re-opens |
| `cargo test -p adctl-gui --test live -- --ignored` | passed (new: OU create/protect/move/delete, list, GPO link, team round trip, viewer `403`); autopilot screenshots `10-organization.png`, `11-teams.png` |
| `tests/acceptance.sh all` (`tests/results/20261204T071918Z-all.md`) | 25 passed, 1 failed, 1 not run (W01). The failure was the new **B12** itself: the test matched `Successfully validated join`, Debian's adcli prints `Sucessfully`. Match fixed, `only t_ou_move` → PASS (`20261204T073233Z-only.md`): computer account of client2 and user dave moved to another OU and back; `adcli testjoin`, machine keytab `kinit -k`, `id`, SSH login all fine |
| Pilot | [vm-pilot-2026-12-04-ou-teams.md](../tests/results/vm-pilot-2026-12-04-ou-teams.md): installer re-run upgrade (restart bug found and fixed), `login_messages.yml` fix, ProdApps for Linux servers in two places, GPO link via a new OU on `adpilot-win10` |

Not done: mail contacts as list members; a WinRM mode; editing GPOs; OU-level
permissions other than the join delegation; a per-host change of
`ad_computer_ou` for an existing inventory entry (set at add time or per
group; an already joined machine is moved on the Organization page).

## Kubernetes (phase D) on a real cluster and the NixOS client booted (2026-12-04)

| Item | Result |
|---|---|
| K8s pilot: new domain `ADK8S.INTERNAL` on a two-node k3s v1.37.3 cluster (Rocky 9.9, SELinux enforcing, Multus 4.3.2 macvlan, local-path/xfs) with the repo's `k8s/` manifests | [k8s-pilot-2026-12-04.md](../tests/results/k8s-pilot-2026-12-04.md): `tests/k8s-pilot/60-verify.sh` **37 PASS, 0 FAIL** — both DCs Ready (readiness `dc-health`, no liveness), `[ALL GOOD]` both ways, SRV on the LAN IPs from the controller and from another VLAN, pod deletion / node reboot keep SID + invocationId, re-provision Job refused (exit 66), `replicas>1` denied by a ValidatingAdmissionPolicy, cordon/anti-affinity keep the DCs apart, Rocky client joined with the Ansible roles (login/sudo/deny/disabled message), authentication survives each DC pod being gone, NTP served, 11 capabilities exactly |
| K8s SYSVOL sync + encrypted backup CronJobs + isolated restore | GPO created on dc1 appears on dc2 after the sync job; backup encrypted in the pod to a public-key Secret; `70-backup-restore.sh` **RESTORE-OK** in a deny-all namespace (same SID, users, GPOs; no TCP to the DCs/gateway/API, control pod reaches the DC) |
| Manifest bugs fixed by the run | 9 (secondary vs default network, IPv6 AAAA leak, random MAC, static IPAM placement, kustomize layout, digest reference without a registry, Multus on k3s, sysvolcheck after gpo create, backup keyring location) — [kubernetes.md](kubernetes.md#pitfalls-found-on-the-real-cluster-all-fixed-in-k8s) |
| NixOS client `adnix-client` (NixOS 25.11, native module, joined to `ADPILOT.INTERNAL`) | [nixos-pilot-2026-12-04.md](../tests/results/nixos-pilot-2026-12-04.md): `nixos/pilot/verify.sh` **24 PASS, 0 FAIL** — join via `samba-ad-join.service` into the delegated OU, `id` identical to Rocky/Ubuntu clients, login/deny/disabled message, sudo rules with rewritten paths, ACL inheritance identical to the Ansible host, break-glass with SSSD stopped, idempotent `nixos-rebuild switch`, reboot without the join password |
| Module bugs fixed by the boot | 8, two of them security-relevant: NixOS' `account sufficient pam_sss.so` **ignored the SSSD access denial** (unauthorized user logged in) and `security.krb5` added a `pam_krb5` login path around SSSD; both closed, plus break-glass independence from SSSD, directories after SSSD, shell fallback, login messages ported — [nixos-client.md](nixos-client.md) |

Phase D is now tested; phase A gains NixOS as a third tested Linux client
family. Open: Windows against the K8s-hosted domain, a container registry and
off-cluster backup copies for production, sops-nix/agenix for the NixOS join
secret.

## Revocation bound, DC failover, Revoke now, WinRM, contacts, host OU, openSUSE, macOS (2026-12-04, evening)

Full evidence: [vm-pilot-2026-12-04-revocation-winrm-suse.md](../tests/results/vm-pilot-2026-12-04-revocation-winrm-suse.md).

| Check | Result |
|---|---|
| `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` | clean |
| `cargo test` | core 42 (new: host variable set/clear/`host: {}`, contact names, OU paths with the Organization character set, macOS detection), server 35 (new: replication messages, WinRM address/user/fingerprint rules, helper never offers Basic and pins HTTPS, request Debug hides the password, macOS/`nc` probes), adctl 32, gui 14 |
| `ansible-lint roles playbooks` | clean (production profile); new role `macos_client`, playbook `revoke-now.yml` |
| `ansible/roles/macos_client/tests/run.sh` | 46 passed (stubbed macOS tools; **not** a macOS test) |
| `admin/tests/smoke.sh` (`tests/results/smoke-20261204-revoke-winrm.log`) | **461 passed, 0 failed** |
| `cargo test -p adctl-gui --test live -- --ignored` | passed |
| `admin/tests/ui-shots.js` (node 22, Playwright 1.63; new pages: revoke offer on Users and Groups, WinRM card in the HTTPS-new, certificate-changed and HTTP states, help macOS and limits) | **218 screenshots, no overflow, no console errors, no failed requests, all phone targets ≥ 44 px** |
| `tests/acceptance.sh all` (B06 and C03 stricter) | **26 passed, 0 failed, 1 not run** (W01, lab; `tests/results/20261204T194120Z-all.md`): B06 new session revoked in 0 s (limit 10 s), NSS lookup 1 s (limit 60 s); C03 logins 0.3–4.9 s right after the SSSD restart with either DC down |
| Lab failover (`tests/failover-measure.sh`, 10 iterations, 20 logins, SSSD restarted with one DC down, immediate login) | before 0 failures but 29.8–31.8 s with DC1 down on Rocky; after **0 failures, 4.9–5.2 s** |
| Lab revocation (`tests/revocation-measure.sh`, window 60 s) | after: 0.3–0.7 s, 88 trials, idle and with an open session |
| Pilot revocation (`tests/vm-pilot/revoke_measure.sh`) | before 6–302 s; after **0–1 s in 80 trials** on Rocky 9 and Ubuntu 20.04 |
| Pilot failover (`samba-dc` stopped on dc1, SSSD restarted, immediate login) | **6/6 OK**, ≤ 6.7 s |
| Pilot DC upgrade (`adctl install` re-run with the new binary, dc1 + `--join` dc2) | binary + ansible tree + `pypsrp` updated, service restarted, `dc-health ready`, `drs showrepl` `[ALL GOOD]` |
| WinRM remote join of `adpilot-win10b` (unjoined and renamed first) | **PASS**: pinned HTTPS, rename → restart → join → restart, `nltest` ok, GPO `Pilot-Test-Banner` applied, machine left joined |
| openSUSE Leap 15.6 client onboarded through the web app | **PASS** after 4 role fixes (compat NSS, home umask, `Defaults targetpw`/`ALL ALL` sudoers, `/etc/sssd` 0750 root:sssd); uid/gid, allowed/denied logins, sudo, homes, ACLs, AppArmor enforcing with 0 denials; 4th run `ok=53 changed=0` (`vm-pilot-onboard-suse-run4.log`) |
| macOS | built, unit-tested with stubs, **unverified** |

## SSSD `access_provider = ad` (account state for key logins), Ubuntu 24.04 / 26.04 clients, OU-move safety (2026-12-05)

Full evidence: [vm-pilot-2026-12-05-access-provider-ubuntu.md](../tests/results/vm-pilot-2026-12-05-access-provider-ubuntu.md);
design: [linux-clients.md#access-provider](linux-clients.md#access-provider).

| Check | Result |
|---|---|
| `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace` | clean; core 43 (new: `login_group_hosts`, `login_groups_in_ou`), server 53, adctl 32, gui 14 |
| Lab, roles with the new default `sssd_access_provider: ad` (clients recreated from images with the LDAP client packages) | `access_provider = ad`, `ad_access_filter` snippet from the resolved DNs on Rocky 9 / Debian 13; third run `changed=0`; after each later role fix a run with changes and one with `changed=0` (`lab-ansible-*-20261205.log`) |
| `tests/acceptance.sh all` (`20261205T001921Z-all.md`) | **27 passed, 1 failed, 1 not run** (W01). New **B13** (disabled/expired/unauthorized refused for SSH **key** logins; disabled still gets the message for password logins) and **B14** (nested group grants login, un-nesting revokes) pass; B08 unchanged (`offline=allow` for a user disabled after his last login, erin denied, break-glass fine); B06 revoked in 0 s. The failure was **C03** (login right after an SSSD restart with one DC down): re-run PASS (`20261205T002929Z-only.md`, 0.3–12.6 s); `tests/failover-measure.sh`: 19/20 then 20/20 OK — SSSD debug shows the restarted DC not yet serving LDAP/DNS at the next iteration, the client going offline and answering from the cache; not an access-check effect ([linux-clients.md#access-provider](linux-clients.md#access-provider)) |
| `tests/acceptance.sh only t_login_messages t_key_login_states t_nested_group t_idempotent` after the PAM profile fix | **4 passed, 0 failed** (`20261205T005514Z-only.md`): B11 message shown, B13, B14, B09 `changed=0` on 3/3 hosts; a fresh home on Debian 13 is `700` |
| Lab OU-move safety (adctl on the controller, `lab-ou-move-login-group-20261205.log`) | `linux-login-production` moved to another OU and back: each move started `Policy re-apply on client1,client2 (login group DN changed)`, filter followed, alice kept logging in to client2 |
| Pilot DC upgrade (`adctl install` re-run, dc1 ×5 as the roles were fixed, dc2 ×3) | ansible tree + binary updated, `adctl.service` restarted, `dc-health ready` |
| **adpilot-u24** (Ubuntu 24.04.5) and **adpilot-u26** (Ubuntu 26.04.1) onboarded through the web app's SSH flow | joined (`ok=67 changed=25`), then `Policy → Apply` ×2 with `changed=0`; **21/21 client checks each** (identities, logins, sudo, 0700 homes, ACL inheritance, disabled message, AppArmor enforcing, no failed units, filter, revoke-now); role fixes: break-glass uid fallback, SSSD socket units, `ad-mkhomedir`, `pam-auth-update` `success=done` + `--force` recovery ([linux-clients.md#ubuntu-24-26](linux-clients.md#ubuntu-24-26)) |
| Access-provider login matrix on **6 pilot clients** (Rocky 9, Ubuntu 20.04/24.04/26.04, openSUSE 15.6, NixOS 25.11; password + key, 6 account states) | **72 of 72 as expected** (`vm-pilot-access-matrix-all.md`); NixOS needed the role's revocation settings (`pac_lifetime`, `pam_id_timeout`, `pam_initgroups_scheme`) ported to the module first |
| Revocation bound on u24/u26 (`revoke_measure.sh`, 10 add + 10 remove per host, idle and with an open session) | **0–1 s in all 80 trials** |
| Pilot OU-move safety (`ou_move_login_group.sh`) | both automatic re-apply jobs succeeded in 40 s, filters followed, alice logged in throughout, 4 audit entries |
| NixOS `accessProvider = "ad"` (`samba-ad-access-filter.service` + env file, fail-closed) | `eval.nix` 20/20 true; deployed; `verify.sh` 23/24 + the fixed `login` section 4/4 |
| Not done | locked-out accounts (lockout is off in Samba's defaults, not measured); macOS not applicable (`dsconfigad`); `admin/tests/smoke.sh`, `ui-shots.js` and the GUI live test were stopped/skipped on request in favour of the real machines (smoke: 253 checks passed before the stop) |


## adctl web admin for the Kubernetes-hosted domain (2026-12-05)

Full evidence: [k8s-pilot-adctl-2026-12-05.md](../tests/results/k8s-pilot-adctl-2026-12-05.md);
design: [kubernetes.md#admin-web-app](kubernetes.md#admin-web-app),
[admin-app.md#execution-backends](admin-app.md#execution-backends-adctl_backend).

| Check | Result |
|---|---|
| `adctl-server` DC execution backend abstraction (`podman exec` unchanged; Kubernetes `pods/exec` over the API with kube-rs, no kubectl); CronJob-backed Backups page; `ADCTL_PUBLIC_URL` | `cargo fmt`, `clippy --all-targets -D warnings`, `cargo test` clean (53 server unit tests incl. argv/env/NUL construction, exec `Status` → exit code with the pilot API server's exact objects, config parsing, backup-log parsing, Job-from-CronJob); lab `adctl.service` rebuilt + restarted: login page 200, alice login 200; pilot (10.0.11.7) login page 200 |
| Image `localhost/adctl:0.1.0-r1` (335 MB, pinned Debian 13 base + binary + ansible-core 2.21.7 venv + collections, tini, uid 65532), loaded by digest on both nodes; `k8s/admin` applied (namespace `samba-ad-admin` PSA restricted, SA with exec on the two DC pods only, macvlan attachment **10.0.11.2**, PVC, seed ConfigMap, Deployment) | pod Running on adk8s-n2, `https://10.0.11.2:8443` reachable from vlan11, certificate SAN includes 10.0.11.2 |
| `tests/k8s-pilot/84-admin-verify.sh` against the real cluster and adk8s-client: auth matrix (admin/viewer/outsider/bad password/disabled/CSRF), 29 pages, user/group/OU/team create+delete with `kinit` and dc2 replication checks, policy, **SSH onboarding of adk8s-client through the app** + policy preview job, DCs (both healthy, `[ALL GOOD]`, 7 FSMO), Backups from the CronJob + **Run backup now** (Job from the template, encrypted bundle), Jobs, Audit, resilience (app pod deleted: same TLS cert/SSH key/audit/jobs/inventory; DC pod deleted: reported unhealthy then healthy, app untouched), RBAC `auth can-i` matrix, secrets hygiene, DC-namespace design rules | **134 passed, 0 failed** (run 3; runs 1–2 fixed test-script issues and the client's sudo setup) |
| `tests/acceptance.sh all` after the work (`20261205T004428Z-all.md`, lab untouched by the K8s work) | **27 passed, 1 failed, 1 not run** (W01): the failure is **C03** (`dc2 down: alice@client1` login not within the window) — the same C03 state as the SSSD `access_provider = ad` run above (`20261205T001921Z-all.md`, 27/1/1); re-run of phase C: 4 passed, C03 failed identically. Not related to adctl (no client/SSSD change here); left to the access-provider work |
| Not done | `admin/tests/smoke.sh` and `ui-shots.js` not run (per instruction); Windows join against the K8s domain; bundle list on Kubernetes is per retained Job, not a PVC listing |

## C03 root cause: DC container MAC pinned (2026-12-05)

Evidence: [lab-c03-dc-mac-20261205.md](../tests/results/lab-c03-dc-mac-20261205.md);
analysis and fix: [linux-clients.md#dc-mac](linux-clients.md#dc-mac).

| Check | Result |
|---|---|
| Why C03 failed on every run since the `access_provider = ad` switch, but never by hand | every start of a DC container got a **random MAC**; the client kept a stale ARP entry for the DC IP (reachable state, no probing for 15–45 s), so a restarted dc1 was a layer-2 black hole for 5–15 s. The test's second phase (dc2 stopped seconds after dc1 came back) restarted SSSD inside that window: dc1 marked `not working`, dc2 down → **offline**; offline `krb5_child` still reached the KDC but could not read the keytab for TGT validation → `Permission denied` → `System error`. The earlier reading ("restarted DC not yet serving") was wrong: `dc-health` was `ready`, DNS answered 1.8 s after the restart. Reproduced 3/3 with a primed ARP entry, identically with `access_provider = simple` (not an access-provider effect) |
| Fix | `PodmanArgs=--mac-address=` in `podman/quadlet/samba-dc.container.j2`; `dc_mac_address` = `02:00` + IPv4 hex (role default, `adctl install` renderer + golden fixtures, lab `dc_run`/`render-quadlet.yml`); the K8s manifests already pinned the MAC this way. `cargo fmt`/`clippy -D warnings`/`cargo test` (33) clean, `ansible-lint` production profile clean |
| `tests/acceptance.sh only t_dc_failover` ×10 | **10 of 10 PASS**, 40/40 logins 0.3–5.0 s (`20261205T072543Z`…`20261205T073035Z-only.md`) |
| `tests/acceptance.sh all` (`20261205T073423Z-all.md`) | **28 passed, 0 failed, 1 not run** (W01) |
| `tests/lab/lab.sh ansible` ×2, B13/B14 | `changed=0 failed=0` on all three clients both runs; B13/B14 PASS (`20261205T074229Z-only.md`) |
| Pilot: `adctl install` re-run on adpilot-dc1 and `--join` on adpilot-dc2 (unit changed → one restart each, `dc-health ready (3s)`), MACs `02:00:0a:00:0b:03/04`; adpilot-rocky + adpilot-u26: dc1 down, dc2 down, and the C03 sequence | **12 of 12 logins OK** (0.3–5.0 s), ARP entries on the pinned MACs throughout |
| Not done | `admin/tests/smoke.sh`, `ui-shots.js` (not needed per instruction); Windows clients not re-measured (they benefit the same way: no ARP convergence after a DC restart) |

## Pilot clients moved to the Kubernetes-hosted domain (2026-12-05)

Report: [tests/results/k8s-clients-2026-12-05.md](../tests/results/k8s-clients-2026-12-05.md).
The existing pilot VMs left ADPILOT.INTERNAL and joined ADK8S.INTERNAL through the K8s
adctl app (SSH onboarding; Windows one-time script; NixOS module); ADPILOT's DCs are shut
down.

| Check | Result |
|---|---|
| Joined via the app: adpilot-rocky, -u24, -u26 (production), adpilot-ubuntu (20.04), adpilot-suse (staging); adnix-client (module); adpilot-win10, adpilot-win10b | PASS (Servers API `joined`, `adcli testjoin`, `nltest /sc_verify`) |
| Only ADK8S referenced (sssd.conf, krb5, resolv.conf, hosts, keytab) | PASS on all |
| Identities, allowed/denied logins (password and SSH key, disabled user), home 0700, sudo allowed/denied, `/srv/app` ACL + inheritance, login message, break-glass | PASS on all (openSUSE: denial without the message text, documented) |
| SELinux/AppArmor enforcing, no unexpected denials | PASS (u26: Ubuntu's own `who` profile only) |
| Policy apply twice | PASS: `changed=0 failed=0` on all 6 inventory hosts |
| Revoke now | PASS: refused on all production hosts at once; restored after re-add |
| Failover: DC pod deleted (dc1, dc2; never scaled) and each DC unreachable from the clients | PASS: Linux logins after `sss_cache -E` + sssd restart; Windows secure channel + Group Policy from the other DC |
| RDP as `ADK8S\k8suser` | PASS on both Windows VMs |
| GPO with settings applied | NOT DONE: needs a Domain Admin of ADK8S for GPO content (empty `K8s-Pilot-GPO` linked through the app and synced to dc2; processed from either DC) |
| Bugs fixed | K8s image ansible-core 2.21 refused Python 3.8 targets → 2.18.20 (r7); NixOS module did not re-run `samba-ad-directories` after a re-join; app did not git-commit host add/remove (fixed by the coordinator, r8 pending) |
