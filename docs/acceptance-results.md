# Acceptance test results

Environment: single lab host (Rocky Linux 9, kernel 5.14, Podman 5.8.2, ext4,
no SELinux), Podman lab from `tests/lab/` on an `--internal` network. DC image
`samba-ad-dc:4.22.11-deb13u1-r1` (Samba 4.22.11, Debian 13). Clients: Rocky 9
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
| W01 | Windows join, RSAT, GPO | **NOT RUN** (no Windows host) |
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

1. **SSSD membership propagation timing.** Removal latency varied 0–109 s with
   `entry_cache_timeout = 60`. Once, a re-granted membership was missing from
   new SSH sessions for > 10 min (NSS showed it) until SSSD restarted. That
   caused the B05 re-run failure. It didn't reproduce on a deliberate retry.
   Investigate on pilot VMs (SSSD debug level 6, memcache, PAC) before you
   commit to a revocation window.
2. **Windows (W01)** not executed. Run
   [windows-administration.md](windows-administration.md) on the pilot network.
3. **SELinux enforcing** hosts not covered (the lab host and client containers
   have no SELinux). Re-run A02/A07 on an enforcing DC host and B02–B05 on an
   enforcing RHEL VM.
4. **`samba_dc_podman` role** is linted and syntax-checked and its parts are
   exercised (Quadlet template under systemd, provision/backup/sync scripts),
   but the role wasn't run end to end. It would have installed packages and
   units on the lab host.
5. **Real network:** macvlan on two physical hosts, OPNsense conditional
   forwarding, firewall scans ([network-and-firewall.md](network-and-firewall.md))
   are untested; the lab used one host and an internal network.
6. **Kubernetes** manifests are not deployed to a cluster.
7. `tests/acceptance.sh` B06 threshold (window + 30 s) may be too tight until
   issue 1 is understood.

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
| W01 Windows: **Group Policy application** | **FAIL (bug)** — non-admin/computer principals can't read SYSVOL (only uid-0 Administrator can), so `gpupdate` can't apply the GPO. Needs a Samba token/idmap investigation; W01 stays open on this. |
| Linux clients onboarded via adctl web app (Rocky 9, Ubuntu 20.04) | PASS after 6 role/installer fixes for Ubuntu 20.04 |
| B01–B04, B07, login messages on the real VMs | PASS — same uid/gid both hosts, unauthorized denied, sudo allowed/denied, home dirs, disabled-account message |
| SELinux enforcing (issue #3) | PASS — rocky enforcing, `ausearch -m avc` empty |
| Issue #1 SSSD propagation measured on real VMs | Grant ~0–1 s; **revoke 0–255 s** (one trial 255 s, others 0–1 s) with `entry_cache_timeout=300`. Revocation latency is real and unbounded within the cache window — do not promise a short revocation SLA. |

Bugs fixed in this pilot (committed): sysvol-sync remote quoting; adctl-core
2nd-host inventory insert; `ad_client_join` krb5.conf.d; `sssd_client` sssctl/-c,
sssd.conf mode, OpenSSH-version-aware keyboard-interactive, non-interactive
pam-auth-update; installer `ansible-core<2.19`. Open: Windows SYSVOL/GPO bug;
`adctl install` seeds no break-glass vault.
