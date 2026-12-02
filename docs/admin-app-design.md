# Admin app design: `adctl`

Status: design approved in chat (2026-12-02). Choice: **both** (a web UI
first, then a native Rust GUI on the same API). Scope for v1: users and
groups, the access policy, server join, and DC health/backups.

**Implementation status (2026-12-02):** steps 1–5 and 7 are done in
`admin/` (`adctl-core`, `adctl-server`), installed as `adctl.service` on
`https://10.0.11.14:8443/`; see [admin-app.md](admin-app.md) for install,
usage, security notes and test evidence. Deviations from the sketch below:
no htmx (plain HTML forms + one hand-written SSE script), the server runs
directly on the host under systemd instead of in a container, and it listens
on the host's existing vlan11 IP `10.0.11.14` rather than `10.0.11.254`.
Added beyond the table: onboarding of real machines over SSH (host-key
confirmation, OS detection, python3 bootstrap, preflight, join with sudo).
Step 6 (`adctl-gui`) is not started.

## Shape

```
 browser (vlan11) ──HTTPS──┐
                           ▼
 adctl-gui (egui) ──HTTPS──► adctl-server (Rust, axum)  ── container on the DC host
                              │  │  │
                              │  │  └─ ansible-playbook (lab.sh / playbooks) — policy apply, join
                              │  └──── podman exec dc1 adposix / samba-tool — users, groups, health, backup
                              └─────── git working tree: access_policy.yml + inventory (commit per change)
```

- One Rust workspace `admin/`: `adctl-core` (domain types, API client),
  `adctl-server` (axum, server-rendered HTML with askama + vendored htmx; no
  Node toolchain needed, the host only has Node 16), `adctl-gui` (egui/eframe,
  calls the JSON API).
- The server exposes the **same operations twice**: HTML pages for the browser
  and `/api/v1/*` JSON for the GUI and scripts. The pages call the same
  handlers.

## Security (non-negotiable)

- **Login with AD credentials** (Kerberos `kinit` against the DCs, password
  never stored or logged). Only members of AD group `linux-identity-admins`
  may log in. A second group, `linux-identity-viewers`, gets read-only access.
- Sessions: random 256-bit ID, server-side store, `HttpOnly; Secure;
  SameSite=Strict` cookie, 30 min idle timeout, CSRF token on every POST.
- TLS: self-signed for the lab (cert pinned in the GUI), real cert later.
  Listen only on the vlan11 IP.
- No shell strings: every external command runs as an argv array. Inputs are
  validated with the same rules as `adposix` (POSIX names, absolute sudo
  paths, no recursive ownership). Secrets (new-user passwords, join password)
  go through stdin only.
- Audit log: who, what, when, result → append-only JSON lines + journald.
- The server needs `podman exec` on the DCs and the Ansible inventory. It runs
  rootful on the DC host. This is the most privileged component, so keep it
  minimal and isolated.

## Features v1

| Area | View | Change |
|---|---|---|
| Users | list POSIX users: uid/gid, groups, enabled state | create (password via form → stdin), enable/disable, reset password, edit shell/home |
| Groups | list `linux-*` groups with gid and members | create, add/remove members |
| Policy | per inventory group: login groups, sudo rules, directories; per-host effective policy (same `effective_access_policy` filter) | edit as a form → write YAML → `--check --diff` preview → apply → git commit |
| Servers | inventory hosts, join state (`adcli testjoin`), last Ansible result | add host to an inventory group → run the client playbook `--limit host` (join password from the vault, stdin) |
| DCs | `dc-health`, `drs showrepl --summary`, FSMO roles, last backup bundle + age | trigger `samba-dc-backup`; `adposix audit` report |

Long-running jobs (Ansible, backup) run as background jobs with streamed
output (SSE) and a job history.

## Delivery steps

1. `adctl-server` skeleton: auth (Kerberos), sessions, CSRF, audit log, and
   read-only users/groups/DC pages. Container image + Quadlet on the lab
   network + vlan11 IP.
2. User/group mutations through `adposix`.
3. Policy view/edit/preview/apply + git commit.
4. Servers: inventory, join flow, job runner with SSE.
5. DC health/backup pages.
6. `adctl-gui` (egui) on the JSON API.
7. Tests: unit tests (validation, policy round-trip), integration tests
   against the Podman lab (login as admin vs viewer vs normal user, each
   mutation verified in AD and on a client), and `cargo clippy -D warnings`.

## Open decisions (defaults used unless you say otherwise)

- Admin group names `linux-identity-admins` / `linux-identity-viewers`.
- vlan11 address for the server: `10.0.11.250` is inside the Kea pool, so I'd
  use `10.0.11.254`.
- Policy changes are committed to the local git repo. Pushing to a remote
  stays manual.
