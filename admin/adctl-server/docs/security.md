# Security model

## Authentication

You log in with an AD account. adctl verifies the password with Kerberos on
the primary domain controller (`kinit` with the password on stdin, into a
memory-only credential cache that dies with the process) and reads your group
memberships. User names must match `^[a-z_][a-z0-9_.-]{0,31}$` before they
are used anywhere. Disabled accounts are rejected.

Failed logins are rate-limited: five failures for the same user name from the
same address within five minutes block further attempts for a while (`429`).
Every attempt, successful or not, is audited.

## Sessions

- A session is a 256-bit random id kept **on the server**; the browser only
  holds it in a cookie marked `HttpOnly; Secure; SameSite=Strict`.
- Idle timeout: 30 minutes (configurable). Logging out invalidates the session
  on the server immediately.
- Sessions live in memory and are lost when the service restarts; everyone logs
  in again. That is a deliberate choice: there is no session store to protect.
- The desktop app logs in through `POST /api/v1/login` and gets the same
  cookie plus the CSRF token.

## CSRF

Every state-changing request (POST, PUT, DELETE) must carry the session's CSRF
token: as the hidden `csrf` field in HTML forms or as the `X-CSRF-Token` header
on the API. The token is compared in constant time; a request without it is
refused with `403`.

The login form itself is protected against *login CSRF* (a third-party page
logging your browser into adctl with the attacker's account): the login page
issues a short-lived signed token in a cookie plus a hidden field, and the POST
must present both. The JSON login accepts only `application/json`, which a
cross-site HTML form cannot send.

## Roles and authorization

Two AD groups decide the role, see [Getting started → Roles](/help/getting-started#roles).
Authorization is enforced on the server for every route: a viewer calling a
mutating endpoint gets `403` whether through the UI or the API, and the UI
additionally hides the forms and greys out the buttons so the limitation is
visible, not surprising. There is no per-object permission model: an admin
can change anything adctl manages.

## What is audited

Every login (including refused ones), logout, and every change: user created,
enabled, disabled, password reset, POSIX attributes changed, group created,
member added or removed, policy replaced, section or rule added or removed,
host added or removed, onboarding started, confirmed and joined, and every
job that was started. Each entry has timestamp, user, source IP, action,
target, result and a short detail.

The log is append-only JSON lines in the state directory (`audit.jsonl`, mode
0600) and is mirrored to the system journal. Nothing in the app can edit it.

## Where secrets live, and where they never go

| Secret | Where it goes | Where it never goes |
|---|---|---|
| Your AD password at login | stdin of `kinit` inside the DC container | argv, environment, logs, audit |
| A new user's or reset password | stdin of `adposix` / `samba-tool` | argv, logs, audit, the job output |
| One-time SSH password when adding a machine | server memory while the onboarding is open (at most 30 minutes), then a 0600 file on tmpfs read once by `SSH_ASKPASS` / `--become-password-file` and deleted when the job ends | argv, inventory, git, job logs |
| The domain join account password | the Ansible variable `ad_join_password`, read by the join role (`no_log`) | the inventory file, git |
| TLS private key, adctl's SSH key, pinned `known_hosts` | the state directory (`state/tls`, `state/ssh`), mode 0600/0700 | the repository |

Every external command is started as an argument vector, never as a shell
string, so nothing you type can become a command. Remote SSH commands are fixed
strings; variable parts (host names from DNS, the domain) are validated against
strict patterns first. The smoke test greps the audit log, job logs, journal
and inventory for every password it used.

## Transport and headers

The service speaks HTTPS only. On first start it generates a self-signed
certificate; browsers warn about it until you replace it, and the desktop app
pins its SHA-256 fingerprint instead of trusting a CA. Responses carry a strict
Content-Security-Policy (`default-src 'self'`; no inline scripts or styles, no
external resources, media from this origin only), `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff` and `Cache-Control: no-store` for pages.

## The service itself

adctl runs on the domain controller host as root, because it needs `podman
exec` into the DC container and the Ansible environment. The systemd unit
applies `NoNewPrivileges`, `RestrictRealtime`, `LockPersonality` and a 0077
umask. Mount-namespace sandboxing is deliberately **off**: `podman exec` needs
writable cgroups, and a private mount namespace corrupts the overlay of a
container created after the service started. Bind the service to the
management network only.

## What adctl does not do

- It does not store passwords, not even hashed.
- It does not grant Linux rights by itself: everything a group gets comes from
  the policy file, which is versioned in git with the user name in each commit.
- It does not manage Windows GPOs or Windows/macOS clients; see
  [Limits](/help/limits#windows-joined-by-adctl-governed-by-group-policy).
