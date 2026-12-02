# adctl: web admin for the Samba AD lab

`adctl-server` is a small Rust (axum) service that gives administrators a
browser UI and a JSON API (`/api/v1/*`) for the things the lab otherwise does
with `podman exec dc1 adposix …`, `lab.sh ansible` and `dc-backup.sh`. It is
the "server" half of the design in [admin-app-design.md](admin-app-design.md);
the native GUI (`adctl-gui`) is a later step and will use the same API.

```
admin/
  adctl-core/      shared types, validation, policy filter port, inventory edits
  adctl-server/    axum server: HTML pages (askama) + /api/v1 JSON + SSE jobs
  deploy/          adctl.service (systemd), askpass-file (SSH_ASKPASS helper)
  tests/smoke.sh   end-to-end test against the running service and the lab
  state/           (git-ignored) TLS cert, SSH key + known_hosts, audit log, job logs
```

## Install and run

Requirements on the DC host: Rust toolchain (`cargo`, used `1.97` from Rocky
AppStream), `podman`, the repo's Ansible venv (`.venv/`), OpenSSH client
(`ssh`, `ssh-keygen`, `ssh-keyscan`).

```sh
cd admin
cargo build --release
install -m 0644 deploy/adctl.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now adctl
```

The unit runs the binary as root from the repo root, listening on
`https://10.0.11.14:8443/` (the host's vlan11 address). Everything is
configurable by flag or `ADCTL_*` environment variable (`adctl-server --help`):
bind address, repo root, inventory directory, DC container names
(first = PDC emulator), realm/domain, admin and viewer group names, the
Ansible and backup commands, backup directory, session timeout, login rate
limit, command timeout.

On first start it generates a self-signed TLS certificate (`state/tls/`) and an
ed25519 SSH key (`state/ssh/id_ed25519`). Browsers will warn about the
certificate; the planned GUI pins it.

## Usage

Log in with an AD account. Members of `linux-identity-admins` get read-write,
members of `linux-identity-viewers` read-only; everyone else is rejected. In
the lab `alice` is an admin and `carol` a viewer (created with
`adposix group ensure` / `adposix member add`).

| Page | Shows | Admin actions |
|---|---|---|
| Users | POSIX users (uid, gid, home, shell, enabled, groups) | create (password via stdin to `adposix user ensure --password-stdin`), enable/disable, reset password (`samba-tool user setpassword`, password on stdin) |
| Groups | POSIX groups with gid, description, members | create, add/remove member |
| Policy | `access_policy.yml` per inventory group + effective policy per host (Rust port of the `effective_access_policy` filter) | edit login groups / sudo rules / directories, add/remove sections, **Preview** (`lab.sh ansible --check --diff` as a job), **Apply + commit** (`lab.sh ansible`, then `git commit -- access_policy.yml`) |
| Servers | inventory hosts, join state (`adcli testjoin`), effective login/sudo groups, last job | add a lab container to a group + run the playbook `--limit host`; **Add a real machine over SSH** (below); remove from group |
| DCs | `dc-health`, `samba-tool drs showrepl --summary`, FSMO owners, backup bundles (latest + age), `adposix audit` | run `podman/dc-backup.sh --lab` as a job |
| Jobs | job history with live output (SSE) | |
| Audit | who did what, when, result | |

Every state-changing form posts a CSRF token; the API expects the same token
in `X-CSRF-Token`. Jobs run one at a time per lane (Ansible runs share a lane,
backups have their own); a second request gets `409`.

### JSON API (for scripts and the GUI)

```
POST /api/v1/login {username,password}  → {username, role, csrf_token} + session cookie
POST /api/v1/logout            GET /api/v1/me
GET  /api/v1/directory | /users | /groups
POST /api/v1/users {name,password,given,surname,primary_group?,home?,shell?}
POST /api/v1/users/{n}/enable | /disable | /password {password,must_change}
POST /api/v1/groups {name,description}
POST /api/v1/groups/{g}/members {member}      DELETE /api/v1/groups/{g}/members/{m}
GET  /api/v1/policy            PUT /api/v1/policy {access_policy:{…}}  (validated, header kept)
GET  /api/v1/policy/effective/{host}
POST /api/v1/policy/preview | /apply          → 202 {job}
GET  /api/v1/hosts             POST /api/v1/hosts {name,group,join}      DELETE /api/v1/hosts/{n}?group=
POST /api/v1/hosts/{n}/join
POST /api/v1/onboard {name,address,port,user,auth:"password"|"key",password?,groups[]}
POST /api/v1/onboard/{id}/confirm   POST /api/v1/onboard/{id}/join   GET /api/v1/onboard[/{id}]
GET  /api/v1/ssh/public_key
GET  /api/v1/dcs | /dcs/audit  POST /api/v1/dcs/backup → 202 {job}
GET  /api/v1/jobs | /jobs/{id} | /jobs/{id}/events (SSE: `line` events, final `done`)
GET  /api/v1/audit?limit=
```

All types live in `adctl-core::types` so the GUI can share them.

### Adding a real machine over SSH

Servers → *Add a real machine over SSH*. The flow has an explicit confirmation
step and stops at the first problem without partial changes:

1. **Scan** – you give inventory name (= AD computer name), SSH host/IP, port,
   user, either a one-time password or "adctl's key is already authorized",
   and the inventory group(s). adctl runs `ssh-keyscan` and shows the host key
   fingerprints.
2. **Confirm** – you compare the fingerprint with the machine
   (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) and confirm. adctl pins
   the key in `admin/state/ssh/known_hosts` (trust on first use, never silently),
   installs its public key into the user's `authorized_keys` (password used
   once, via `SSH_ASKPASS`), then works key-based only: reads `/etc/os-release`
   (distribution, version, family, package manager: RHEL family/dnf,
   Debian+Ubuntu/apt, openSUSE+SLES/zypper; anything else is refused),
   installs `python3` and `dig` if missing (`sudo -S` with the one-time
   password when the user is not root), and runs the preflight checks **on the
   target**: SRV lookup of `_ldap._tcp.<domain>`, clock offset against the DC
   host (< 300 s), TCP reachability of 88/389/445/464 on every DC from the SRV
   answer. The page shows OS details and the check table; a failed check
   stops here.
3. **Join** – the host is added to `hosts.yml` under the chosen group with
   `ansible_host`, `ansible_port`, `ansible_user`, `ansible_connection: ssh`,
   `ansible_ssh_private_key_file` and `ansible_ssh_common_args` pointing at the
   pinned `known_hosts` (`StrictHostKeyChecking=yes`), plus `ansible_become: true`
   for non-root users. The client playbook runs `--limit <host>` as a streamed
   job (`local_breakglass`, `ad_client_join`, `sssd_client`, `access_policy`);
   the sudo password is passed with `--become-password-file` pointing at a
   0600 file on tmpfs that is deleted when the job ends. On success the
   inventory change is committed. The Servers page then shows join state and
   effective policy.

The roles were extended for this: `ad_client_join` installs packages with
`dnf`, `apt` or `zypper` (`ad_client_packages_suse` added; Ubuntu uses the
Debian list) and fails clearly on other families; `sssd_client` configures
PAM/NSS with `authselect` (RHEL), `pam-auth-update` (Debian/Ubuntu) or
`pam-config` (SUSE). The SUSE path is untested (no SUSE image in the lab).

**Lab limitation.** The lab DCs live on the internal `adlab` network and
`ad.example.com` is only resolvable there, so a machine that is *only* on the
LAN/vlan11 cannot join the lab domain: its SRV preflight fails (by design). The
SSH flow was tested end to end against a lab container (`client4`) attached to
both `adlab` and `lab-vlan11` (SSH to `10.0.11.2`, outside the DHCP pool), and
OS detection against `client2` (Debian) over SSH. For a real pilot the DCs
need LAN addresses (macvlan, see the production Quadlets) and the LAN DNS must
delegate the AD zone to them.

For real machines also set `ad_client_packages_offline: false` (it is `true`
in the lab inventory because the lab network has no egress) and make sure the
join account password is available to Ansible as `ad_join_password`.

## Security notes

- **Authentication**: `podman exec -i -e KRB5CCNAME=MEMORY:adctl dc1 kinit
  <user>@REALM` with the password on stdin (memory credential cache, dies with
  the process). Usernames must match `^[a-z_][a-z0-9_.-]{0,31}$` before they
  touch argv. Role from direct membership in the two groups via
  `adposix --json show`. Disabled accounts are rejected.
- **Sessions**: 256-bit random id, server-side map, cookie `HttpOnly; Secure;
  SameSite=Strict`, 30 min idle timeout, sessions are lost on restart (by
  design). CSRF token per session, constant-time compared, required on every
  POST/PUT/DELETE (form field or `X-CSRF-Token`). 5 failed logins per
  user+IP in 5 minutes → `429`.
- **Secrets**: user passwords, join/sudo passwords and the one-time SSH
  password only ever go to a child's stdin or to a 0600 file on tmpfs read by
  `SSH_ASKPASS`/`--become-password-file` for one run; never in argv, env,
  logs, audit, inventory or git. The one-time password is held in server
  memory only while an onboarding is open (max 30 min) and zeroed afterwards.
  `admin/tests/smoke.sh` greps the audit log, job logs, journal and inventory
  for every password it used.
- **Commands**: every external command is an argv array
  (`tokio::process::Command`); no shell string ever contains user input.
  Remote SSH commands are fixed strings; variable parts (hostnames from DNS,
  domain) are validated against strict patterns first.
- **Validation**: the same rules as `adposix` and the Ansible filter (POSIX
  names, absolute sudo commands, no `recurse`, no system paths, ACL perms,
  octal modes, inventory group names, host names/IPs, ports).
- **Audit**: append-only JSON lines (`admin/state/audit.jsonl`, 0600) and the
  journal (`journalctl -u adctl`): user, IP, action, target, result, detail.
- **Privilege**: the server runs as root on the DC host (it needs `podman exec`
  and the Ansible venv); the unit applies `NoNewPrivileges`, `RestrictRealtime`,
  `LockPersonality`, `UMask=0077`. Mount-namespace sandboxing
  (`ProtectSystem`, `ProtectKernelTunables/Modules`, `ProtectControlGroups`,
  `PrivateTmp`) must stay off: `podman exec` needs writable cgroups, and a
  container created after the service started would be mounted a second time
  by `podman cp` inside the private namespace, corrupting its overlay
  filesystem (observed as `mkdir: /root/...: No such file or directory` during
  the first join of `client4`). Listen only on the vlan11 IP. Response
  headers: CSP `default-src 'self'`, `X-Frame-Options: DENY`, `no-store`.
- Policy writes follow the symlink `inventories/lab/.../access_policy.yml →
  inventories/example/...`, keep the header comment block and the file mode;
  inline comments inside the YAML body are not preserved by the round trip.

## What was tested

- `cargo fmt`, `cargo clippy --all-targets -D warnings`, `cargo test`
  (validation; policy YAML round trip; Rust `effective()` vs the Python filter
  on the example policy for 7 group combinations; inventory add/remove incl.
  host vars; os-release parsing).
- `admin/tests/smoke.sh` against the installed service (see the final report /
  `tests/results/` for the run log): logins alice (admin) / carol (viewer:
  mutations `403`, write forms hidden) / bob (`403`) / wrong password (`401`),
  missing CSRF (`403`), rate limit (`429`); create group + user, membership,
  verification with `adposix show` and `id` on client1, disable/enable,
  password reset verified with `kinit` (old password rejected), AD password
  policy error surfaced; policy edit → preview → apply → commit → sssd.conf on
  client3 → SSH login of the new user to client3 allowed → revert; lab
  container `client4` added and joined via the API; SSH onboarding of
  `client4` at `10.0.11.2` as a non-root sudo user (fingerprint check, key
  install, Rocky/dnf detection, 3 preflight checks, join with `become`,
  `adcli testjoin`); Debian detection on client2 over SSH; backup job
  producing a new encrypted bundle; audit log completeness and absence of
  every password in logs; logout invalidates the session.

Not done: `adctl-gui` (design step 6), SUSE end-to-end test, a real external
machine joining the lab domain (see the lab limitation above).
