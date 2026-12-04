# active-memory handoff: Samba AD + SSSD + Ansible (samba-ad), next: adctl admin app

**Handoff #1** · 2026-12-02 · Lineage: #1 (2026-12-02): built and lab-tested Samba AD Podman pilot (phases A–C), K8s manifests, NixOS module, put lab clients on vlan11, designed the adctl admin app (web + Rust GUI)

## 0. Instructions for Claude (read first)

You are continuing work from a previous chat. That chat is gone; this file is the complete context and the source of truth.

1. Read this whole file before replying.
2. Follow sections 3 (Style), 4 (Hard rules) and 5 (Corrections) in every reply, for the rest of this chat. They override your defaults.
3. Use the values in section 8 exactly. Never round, re-estimate, or "correct" them.
4. Do not suggest anything listed in section 7 (Changed / rejected) again unless the user brings it up.
5. Code word: None active. If the user types /amcodeword, start every reply with the phrase they choose (default "Yes Boss!")
6. Your first reply: at most 5 lines covering the goal, the current state, and the next step (section 11). Mention any files from section 13 that were not attached. Ask the questions in section 12 if there are any. End with "Ready to continue with <next step>?" Then wait for the user's go.

## 1. Mission
- **Goal:** Containerized Samba AD (RFC2307 POSIX attrs) for central Windows+Linux auth; SSSD on Linux (`ldap_id_mapping = false`); Ansible as the single source of Linux access policy (SSH login, sudo, directory permissions). Podman Quadlets first, then Kubernetes. Current sub-goal: build **adctl**, a management app (web UI + native Rust GUI on one API) for users, groups/permissions, servers and DCs.
- **Done looks like:** user's original brief, sections 11 (acceptance tests) and 12 (deliverables) all satisfied; pilot + recovery tests pass before any production migration. For adctl: the v1 feature table in `docs/admin-app-design.md` working against the lab and tested.
- **Why it matters / context:** AD holds users, passwords, UID/GID values and memberships; Ansible enforces SSH access, sudo rules and filesystem permissions referencing those AD groups.

## 2. About the user (as relevant to this work)
- Runs a home/lab network behind OPNsense 26.7 (router 10.0.11.1); Claude runs on the user's mini PC (hostname `RockyLinux-Controller`, Rocky Linux 9.8, kernel 5.14, root, Podman 5.8.2, Rust 1.92 / cargo available, Node 16.20.2 only).
- Owns a domain (AD must be a subdomain of it); the real domain name has NOT been given yet.
- Comfortable with SSH, Podman, Ansible; prefers Rust for GUI tooling.
- Email (identity only): admin@hostme.co.il.

## 3. Style & communication
- **Language:** English.
- **Tone:** direct, technical, honest about what was and was not tested.
- **Reply length:** concise summaries with tables/bullets; details in repo docs.
- **Formatting:** markdown headings, tables, code blocks for commands; no emojis needed.
- **Working style:** the user gives high-level asks and expects Claude to act autonomously, verify by actually running things, and report evidence. Ask only for genuine decisions (used AskUserQuestion for app type/scope).
- **Avoid:** claiming success without evidence; hiding failures; editing `tests/acceptance.sh` while a run is in progress.

## 4. Hard rules (word for word, from the user's brief)
1. "Implement Podman Quadlet deployment first." / "Add Kubernetes manifests after the Podman deployment passes acceptance tests."
2. "Do not implement a custom authentication service or POSIX plugin." / "Do not extend the AD schema in the initial implementation."
3. "Use placeholders until these values are supplied." / "Do not use .local for the AD domain."
4. "Pin the container image version and digest." / "Separate first-time provisioning from normal startup." / "Never re-provision an existing domain when a container restarts."
5. "Keep passwords out of arguments, Git, generated manifests and logs."
6. "Do not assume rootless deployment is supported." / "Do not silently default to --privileged."
7. "Document all required AD TCP/UDP ports and enforce LAN/VPN only." / "Use host time synchronization; the container must not change host time."
8. "Do not replace existing DHCP or unrelated DNS configuration automatically." / "Keep DC startup independent of services that require AD authentication."
9. "Do not assign POSIX attributes to built-in AD accounts indiscriminately." / "Prevent duplicate allocations, including concurrent administration."
10. "AD stores membership; Ansible stores policy." / "Avoid expressing the same access rule independently in several templates." / "Do not grant Linux root privileges automatically to all Domain Admins."
11. "Preserve a local emergency administrator." / "Do not disable SELinux or AppArmor to make the deployment work." / "Never recursively change filesystem ownership without a reviewed migration map."
12. "For NixOS, provide a native configuration module for client integration rather than editing generated system configuration files."
13. "Keep Windows policy administration separate from Linux Ansible enforcement."
14. "Never share the AD database volume between DCs." / "Do not scale a provisioned DC by increasing replica count." / "Avoid an HTTP ingress or a generic load balancer hiding DC identities." / "Avoid destructive liveness checks that cause restart loops during recovery."
15. "Do not treat a live database volume copy as a verified AD backup." / "Test restore in an isolated network."
16. "Do not migrate production authentication until the pilot and recovery tests pass."
17. Phases: "A. Single DC + one Linux client + one Windows client. B. POSIX identities and group-based policies. C. Second DC, backup and restore validation. D. Kubernetes deployment. E. Gradual migration of existing servers."
18. Environment rules learned: commit/push only when the user asks; never download+run release binaries (sandbox denied kustomize/kubeconform); never `rm -rf $VAR` without `${VAR:?}`; don't touch unrelated containers `lan-pxe`, `telltale`.

## 5. Corrections log
| # | Claude did | The user wanted |
|---|---|---|
| 1 | Exposed client1 only via podman default net 10.88.0.51 + SSH jump through the host | "You can put them on the same machine network for being accessible it's vlan that created specifically for these type of tests" → clients now on vlan11 (10.0.11.251–253) |
| 2 | (self-found) Claimed RHEL authselect orders `sss` before `files` | Verified false: Rocky 9 = `files sss systemd`; docs fixed |
| 3 | (self-found) Docs claimed revocation "0–15 s" | Measured 0/6/109 s + one >10 min stale re-grant; docs now say open issue |

## 6. Decisions
| Decision | Why |
|---|---|
| Own DC image: Debian 13 trixie-slim @digest + samba-ad-dc 2:4.22.11+dfsg-0+deb13u1 (Heimdal) | pinned, Debian security support; samba-in-kubernetes image rejected (section 7) |
| Rootful Podman, `--cap-drop ALL` + CHOWN,DAC_OVERRIDE,FOWNER,FSETID,KILL,SETGID,SETUID,SETPCAP,NET_BIND_SERVICE,SYS_CHROOT,SYS_ADMIN, no-new-privileges | measured: SYS_ADMIN needed for security.NTACL (provision AND runtime SYSVOL/GPO ACLs); userns/rootless impossible |
| macvlan dedicated IP per DC (prod); chronyd `-x` in container serves NTP+signd, never sets clock | brief |
| Entry modes run/provision/join/restore/backup; run refuses empty (rc 64) / partial (65); creation refuses non-empty (66) | brief |
| `adposix` allocates IDs only on PDC emulator, CAS on msSFU30MaxUidNumber/GidNumber in ldb transaction; range stored in NIS domain object description `adposix:uid=…;gid=…` | no schema extension, no duplicates |
| SSSD `access_provider = simple` + `simple_allow_groups` from Ansible; `ad_gpo_access_control = disabled`; `sudoers: files` only | one login mechanism; GPO separate |
| SYSVOL: one-way push from PDC emulator (`podman/sysvol-sync.sh`) + `ntacl sysvolreset` | Samba 4.22 has no SYSVOL replication (verified) |
| Join role joins only if keytab lacks host principal; fails (no rejoin) if testjoin fails | avoid rotating machine pw on transient DC outage |
| adctl: **Both** web UI (Rust axum, server-rendered askama + vendored htmx) and native Rust GUI (egui) on same `/api/v1` | user's call |
| adctl v1 scope: View hosts and access; Edit policy + apply; Add/join new servers; DC health/backups (+ users/groups) | user's call |

## 7. Changed / rejected
- ❌ quay.io/samba.org/samba-ad-server (Samba 4.24.7, Fedora 44, MIT KDC): `admin_password` and user passwords in `/etc/samba/container.json`; default CMD `run --setup=provision --setup=populate` provisions on start.
- ❌ Rootless / user-namespaced DC (security.* xattrs not settable).
- ❌ `--privileged`.
- ❌ Downloading kustomize/kubeconform binaries (sandbox denied) → PyPI `kubernetes-validate` + `k8s/render.py`.
- Lab network with aardvark DNS → `--disable-dns` (aardvark broke AD SRV lookups).
- client1 on podman default net 10.88.0.51 → removed; clients on vlan11 via `lab-vlan11`.
- ❌ Native-only Rust GUI (needs DC/Ansible access + creds on each machine) → "Both".

## 8. Data & facts (exact)
| Item | Value |
|---|---|
| Repo | `/root/claude-remote/samba-ad` (git init, NOT committed, no remote) |
| Placeholders (prod) | realm `AD.EXAMPLE.COM`, domain `ad.example.com`, NetBIOS `EXAMPLE`, DC IPs `192.0.2.10/.11`, forwarder `192.0.2.1` |
| Base image | `docker.io/library/debian:trixie-slim@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d` |
| Pins | SAMBA `2:4.22.11+dfsg-0+deb13u1`, CHRONY `4.6.1-3+deb13u2`, KRB5 `1.21.3-5+deb13u2`; image `localhost/samba-ad-dc:4.22.11-deb13u1-r2` |
| Extra pkgs needed | `samba-ad-provision`, `tdb-tools` (backup) |
| ID range | uid/gid `200000-299999`; linux-users gid 200000; alice uid 200000 |
| Lab net `adlab` | 10.89.250.0/24, --internal --disable-dns; dc1 .10, dc2 .11, client1 .21 (Rocky 9), client2 .22 (Debian 13), client3 .23 (Rocky 9, staging) |
| vlan11 | 10.0.11.0/24, gw 10.0.11.1 (OPNsense opt4), host 10.0.11.14 on `virbr0`; Kea pool 10.0.11.10–10.0.11.250; statics .12 .14 .28 .102 |
| Lab clients on vlan11 | podman net `lab-vlan11` (bridge unmanaged on virbr0): client1 10.0.11.251, client2 .252, client3 .253 |
| adctl planned IP | 10.0.11.254 (outside pool) |
| Host other IPs | Tailscale 100.98.231.44, 192.168.55.100 |
| OPNsense access | `ssh -i ~/.ssh/id_rsa_ro -o IdentitiesOnly=yes root@10.0.11.1` (read-only use) |
| Lab users | alice (login-production, admins-production → full sudo), bob (login-production, app-writers, sudo systemctl restart/status app.service), carol (login-production, app-readers), dave (login-all), erin (no login group → denied); join acct `svc-linux-join` |
| Lab passwords | files `tests/lab/state/user_<name>`, `admin_password`, `join_password` (0600) [secret removed: re-enter it] |
| SSSD lab | entry_cache_timeout 60 (prod default 300), offline_credentials_expiration 1 day |
| DC2 | systemd `adlab-dc2.service` from `/etc/containers/systemd/adlab-dc2.container` (autostarts at boot) |
| Final test results | clean run 21 pass/1 fail(B09, fixed lab bug)/1 not run(W01); rerun A 8/8, B 9/10 (B05 fail, open issue), C 4/4 |

## 9. People, terms & names
- **People:** the user (owner/admin).
- **Terms:** "test container" = lab clients; "ad container" = dc1/dc2; vlan11 = "vlan created specifically for these type of tests".
- **Names in use:** `adposix` (range/group/user/member/show/audit), `dc-entrypoint`, `dc-setup`, `dc-health`, `samba-dc-provision`, `samba-dc-backup`, `samba-dc-sysvol-sync`, roles `samba_dc_podman`, `ad_client_join`, `sssd_client`, `access_policy`, `local_breakglass`; filter `effective_access_policy`; groups `linux-users`, `linux-login-all`, `linux-login-production`, `linux-admins-production`, `linux-app-readers`, `linux-app-writers`; planned `linux-identity-admins`, `linux-identity-viewers`; app name `adctl` (crates `adctl-core`, `adctl-server`, `adctl-gui` in `admin/`).

## 10. Work state
| Item | Status | Location | Notes |
|---|---|---|---|
| DC image + scripts | done, tested | `image/` | |
| Quadlets + backup timer | done; template used for DC2 under systemd | `podman/quadlet/*.j2` | real 2-host macvlan untested |
| Ansible roles/inventories/policy | done, lint clean | `ansible/` | `samba_dc_podman` role not executed end-to-end |
| Lab + acceptance suite | done | `tests/lab/lab.sh`, `tests/acceptance.sh`, `tests/run-all.sh`, `tests/restore-test.sh` | results in `tests/results/` |
| NixOS module | evaluates (nixpkgs 25.11), not booted | `nixos/` | |
| K8s manifests | schema-valid (1.33), not deployed | `k8s/` | |
| Docs/runbooks | done | `docs/*.md`, `README.md` | incl. `acceptance-results.md` |
| adctl design | approved | `docs/admin-app-design.md` | |
| adctl code | not started | `admin/` (planned) | |

Lab admin commands: `podman exec -it dc1 bash`; `podman exec dc1 adposix member add linux-app-writers carol`; `podman exec -it dc1 samba-tool user setpassword alice`; policy apply `tests/lab/lab.sh ansible --check --diff` then without `--check`.

## 11. Next steps
1. **Next action:** adctl step 1: create Rust workspace `admin/` with `adctl-server` (axum): Kerberos login restricted to `linux-identity-admins`/`linux-identity-viewers` (create these groups via adposix), sessions + CSRF + audit log, read-only users/groups/DC pages; containerize and run on 10.0.11.254.
2. Steps 2–7 of `docs/admin-app-design.md` (mutations, policy edit/apply+git, servers/join with SSE jobs, DC health/backups, egui GUI, tests).
3. Pilot items: Windows W01, SELinux enforcing retests, SSSD propagation-timing investigation, real 2-host deployment.

## 12. Open questions ⚠️
- Real AD subdomain / realm / NetBIOS name (needed to put a pilot domain on vlan11 and test Windows).
- Confirm adctl defaults: group names `linux-identity-admins`/`linux-identity-viewers`, IP 10.0.11.254, local git commits only (no push).

## 13. Re-attach checklist
- Nothing to attach (everything is in `/root/claude-remote/samba-ad` on this machine; start by reading `docs/admin-app-design.md` and `docs/acceptance-results.md`).

---
<sub>Audit: 13/13 sections · 18 rules · 3 corrections · 30 data points · secrets removed: yes · generated by active-memory</sub>
