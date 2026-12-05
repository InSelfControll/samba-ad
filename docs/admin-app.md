# adctl: web admin for the Samba AD lab

`adctl-server` is a small Rust (axum) service that gives administrators a
browser UI and a JSON API (`/api/v1/*`) for the things the lab otherwise does
with `podman exec dc1 adposix …`, `lab.sh ansible` and `dc-backup.sh`. It is
the "server" half of the design in [admin-app-design.md](admin-app-design.md);
the native GUI (`adctl-gui`, [below](#adctl-gui-native-desktop-app)) uses the
same API.

```
admin/
  adctl-core/      shared types, validation, policy filter port, inventory edits
  adctl-server/    axum server: HTML pages (askama) + /api/v1 JSON + SSE jobs
  adctl-gui/       native desktop app (egui/eframe) on /api/v1, certificate pinning
  deploy/          adctl.service (systemd), askpass-file (SSH_ASKPASS helper)
  deploy/k8s/      Containerfile + entrypoint for the Kubernetes deployment (k8s/admin)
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

### Execution backends (`ADCTL_BACKEND`)

Everything adctl does *on a domain controller* is one operation: "run this
argv inside DC *name*, with these environment variables and this stdin"
(`adctl-server/src/backend.rs`, `Backend::run`). Two implementations exist and
the rest of the server does not know which one it talks to:

| `ADCTL_BACKEND` | What runs | DC names (`ADCTL_DCS`) | Credentials |
|---|---|---|---|
| `podman` (default; the lab, the installer's single-host deployment) | `podman exec [-i] [-e K=V]… <container> argv` on this host | container names (`dc1,dc2`, `samba-dc`) | root on the DC host |
| `kubernetes` | the `pods/exec` subresource of the Kubernetes API over a websocket (`kube-rs`; no `kubectl` binary), container `ADCTL_K8S_CONTAINER` (`samba`) of the pod in `ADCTL_K8S_NAMESPACE` (`samba-ad`); variables are applied with `env K=V … argv` inside the pod (there is no `-e` in exec) | pod names (`samba-dc-dc1-0,samba-dc-dc2-0`) | the pod's ServiceAccount token in-cluster, `$KUBECONFIG` outside |

Through this go: `kinit` (login), `adposix` (users, groups, members, audit,
role lookup), `samba-tool` (setpassword, `drs showrepl`, `fsmo show`),
`dc-health`, and the python helpers `adlist.py`, `adrepl.py` (replicate now,
also the DC step of *Revoke now*), `adorg.py` (OUs, teams, moves, GPO links,
lists), `adwin.py` (Windows accounts). Secrets stay on stdin in both cases;
a Kubernetes exec with `stdin` is exactly what `kubectl exec -i` does. The exit
code comes from the `Status` object the API server sends when the process ends
(`NonZeroExitCode` → the code; command not found / container not running →
reported in stderr, `code: None`), so `Output::success()` and `message()`
behave as with podman. Timeouts abort the websocket.

What does **not** go through the backend and therefore differs on Kubernetes:

- **Backups**: with `ADCTL_K8S_BACKUP_CRONJOB=<name>` the Backups page shows
  the `k8s/ops` backup CronJob (schedule, suspended or not, retained Jobs with
  the bundle name/size/recipient parsed from each Job's pod log) and *Run
  backup now* creates a Job from the CronJob's template (what `kubectl create
  job --from=cronjob/…` does) and follows its log as an adctl job
  (`kube_backup.rs`, `Step::Dynamic`). Key, schedule, retention and off-host
  copy are read-only there (`BackupSettings::managed_by`, HTTP 400 on edit):
  they live in the manifest. Without the variable, backups are "not
  supported" as in a lab without a backup command.
- **Join-state probes** of lab containers (`ansible_connection:
  containers.podman.podman`) still use `podman exec` on the local host: they
  are clients, not DCs, and exist only in the Podman lab. SSH probes and
  onboarding are identical on both backends (the pod carries its own key).
- The **SYSVOL sync** is not an adctl feature on either platform (systemd
  timer / CronJob).

`ADCTL_PUBLIC_URL` (new, both backends): the URL users reach the server at
when it differs from `https://<bind>` — on Kubernetes the pod binds
`0.0.0.0:8443` and is reached on its LAN attachment. It is used for the
one-time download links, the Windows join script and as an extra TLS
certificate name.

Deployment on Kubernetes: [kubernetes.md, "Admin web app"](kubernetes.md#admin-web-app).

## Usage

Log in with an AD account. After login you land on the **Dashboard** (`/`):
DC health, replication, last backup age, user/group/server counts, recent
jobs and recent audit events. The UI is a responsive, server-rendered design
system (light/dark, sidebar on desktop, drawer on phones; see
[ui-design-system.md](ui-design-system.md)); `admin/tests/ui-shots.js`
renders every page with Playwright and checks for horizontal overflow,
console errors and touch-target size, and `admin/adctl-server/screenshots/`
holds reference renders.

 Members of `linux-identity-admins` get read-write,
members of `linux-identity-viewers` read-only; everyone else is rejected. In
the lab `alice` is an admin and `carol` a viewer (created with
`adposix group ensure` / `adposix member add`).

| Page | Shows | Admin actions |
|---|---|---|
| Users | POSIX users (uid, gid, home, shell, enabled, OU, groups) | create (password via stdin to `adposix user ensure --password-stdin`) **in a chosen OU**, enable/disable, reset password (`samba-tool user setpassword`, password on stdin), tick one or many and **move** them to another OU |
| Groups | security groups (POSIX gid) and **distribution lists** (type badge, mail, scope, managed by, OU), members | create a security group (`adposix group ensure --ou`) or a distribution list (`groupType` distribution, global/universal, `mail` required and unique, optional `managedBy`, **no gidNumber**), add/remove member, convert security ↔ distribution (confirm; refused while the policy names the group), bulk move |
| Teams | `/teams`, `/teams/new`, `/teams/{slug}`: a team = OU (default under `OU=Teams`) + security group `team-<slug>` (POSIX gid) + optional distribution list `dl-<slug>` (`<slug>@<mail domain>`, containing the team group) + optional manager (`managedBy`). The detail page shows members, the groups, the access of the team group (link to Group permissions) and the other objects in the OU | wizard creates everything in one step; remove (confirm) deletes only empty structures: memberships must be dropped explicitly, other objects moved out to a chosen OU, never while the policy names the group |
| Organization | `/organization?ou=<relative DN>`: the OU tree as nested `<details>` (collapsible without JS, stacks on phones) with object counts, `system` / `protected` / `team` badges; per OU its objects, join delegations and **GPO links** ([below](#organization-ous-moves-gpo-links)) | create OU (name, parent, description, optional Linux/Windows join delegation), rename, re-parent, delete **only when empty** (confirm), delegate joins, bulk-move the selected objects, link/unlink a GPO, enforce / disable a link |
| Policy | `access_policy.yml` per inventory group + effective policy per host (Rust port of the `effective_access_policy` filter) | edit login groups / sudo rules / directories, add/remove sections, **Preview** (`lab.sh ansible --check --diff` as a job), **Apply + commit** (`lab.sh ansible`, then `git commit -- access_policy.yml`) |
| Group permissions | per AD group (every group named in the policy, every `linux-*` group, the two adctl role groups): members with nested groups, login access per inventory group resolved to hosts (direct vs via `linux_clients`), sudo rules with hosts, directories with owner/group/mode, ACL perms, access vs default ACL and hosts, adctl role, the exact `access_policy.yml` keys; **missing in AD** badge for groups the policy names but AD lacks; `?q=` filter (JS live filter on top). `/permissions`, `/permissions/{group}`; computed by `adctl_core::permissions::compute`, cross-checked against `policy::effective` in the test suite | read-only for everyone |
| Help | in-app documentation (`/help`, `/help/{page}`): getting started with the narrated tour video, concepts, how-to guides, security model, limits and known issues, troubleshooting, glossary; sidebar with pages + in-page TOC; every page header has a **?** link to its topic | — |
| Servers | inventory hosts, join state (`adcli testjoin` over SSH or `podman exec`, DC health for `samba_dcs`; see [Join-state probe](#join-state-probe)), effective login/sudo groups, last job; a separate **Windows machines** table (type badge, pending/joined, OS, DNS, OU) | add a lab container to a group + run the playbook `--limit host`; **Add a real machine over SSH** (below); remove from group; **Add Windows machine** ([below](#windows-machines)) |
| DCs | `dc-health`, `samba-tool drs showrepl --summary`, FSMO owners, backup bundles (latest + age), last backup run, `adposix audit` | run the backup as a job — only once backups are configured; otherwise a **Set up backups** call to action |
| Backups | `/dcs/backups`: configured/not, recipient key, off-host target, retention, timer, last run, bundles ([below](#backups)) | generate a key (one-time private-key download), import a public key, off-host target + test connection, retention, schedule, verify newest bundle |
| Jobs | job history with live output (SSE) | |
| Audit | who did what, when, result | |

Every state-changing form posts a CSRF token; the API expects the same token
in `X-CSRF-Token`. The login form itself carries a **pre-session token**
(signed `adctl_login` cookie + hidden `login_csrf` field, double submit) so a
third-party page cannot log a browser into adctl with attacker credentials;
the JSON API login needs none because it only accepts `application/json`
(a form body gets `415`), which a cross-site form cannot send. Jobs run one at
a time per lane (Ansible runs share a lane, backups have their own); a second
request gets `409`.

### JSON API (for scripts and the GUI)

```
POST /api/v1/login {username,password}  → {username, role, csrf_token} + session cookie
POST /api/v1/logout            GET /api/v1/me
GET  /api/v1/directory | /users | /groups
POST /api/v1/users {name,password,given,surname,primary_group?,home?,shell?}
POST /api/v1/users/{n}/enable | /disable | /password {password,must_change}
POST /api/v1/users/{n}/posix {home?,shell?}   (adposix user ensure --home/--shell)
POST /api/v1/users … also takes {ou?,new_ou?}: the container, and a new OU to create inside it
POST /api/v1/groups {name,description,kind?:"security"|"distribution",scope?:"global"|"universal",mail?,managed_by?,ou?,new_ou?}
POST /api/v1/groups/{g}/convert {kind,mail?}   DELETE /api/v1/groups/{g}   (empty, not in the policy, not built-in)
GET  /api/v1/ous                               → {base_dn,domain,ous[],objects[],gpos[],domain_links[],defaults}
POST /api/v1/ous {name,parent,description,delegate_linux_join?,delegate_windows_join?} → 201 {rel,…}
PATCH /api/v1/ous?ou=REL {name?,parent?,description?}   DELETE /api/v1/ous?ou=REL   (409 unless empty; 409 for system/protected)
POST /api/v1/ous/delegate?ou=REL {purpose:"linux"|"windows"}
POST /api/v1/ous/gpo-links?ou=REL {gpo:"{GUID}",enforced,disabled}   DELETE /api/v1/ous/gpo-links?ou=REL&gpo={GUID}   (ou empty or @root = the domain)
POST /api/v1/move {kind:"user"|"group"|"computer",names[],target,new_ou?}
GET  /api/v1/teams | /teams/{slug}   POST /api/v1/teams {name,slug?,parent?,description,create_list,manager?,members[]} → 201 team
DELETE /api/v1/teams/{slug}?remove_members=&move_contents_to=
PUT  /api/v1/hosts/groups/{group}/computer_ou {ou?,new_ou?}   (both empty: inherit again)
POST /api/v1/groups/{g}/members {member}      DELETE /api/v1/groups/{g}/members/{m}
GET  /api/v1/policy            PUT /api/v1/policy {access_policy:{…}}  (validated, header kept)
GET  /api/v1/policy/effective/{host}
GET  /api/v1/permissions | /permissions/{group}   (404 for a group neither in the policy nor linux-*/role in AD)
POST /api/v1/policy/preview | /apply          → 202 {job}
GET  /api/v1/hosts             POST /api/v1/hosts {name,group,join,ou?,new_ou?}      DELETE /api/v1/hosts/{n}?group=
POST /api/v1/hosts/{n}/join
POST /api/v1/onboard {name,address,port,user,auth:"password"|"key",password?,groups[],ou?,new_ou?}
POST /api/v1/onboard/{id}/confirm   POST /api/v1/onboard/{id}/join   GET /api/v1/onboard[/{id}]
GET  /api/v1/ssh/public_key
GET  /api/v1/dcs | /dcs/audit  POST /api/v1/dcs/backup → 202 {job}   (400 until backups are configured)
GET  /api/v1/backups           PUT /api/v1/backups/settings {offhost_target,keep_local,schedule_time,schedule_enabled}
POST /api/v1/backups/key/generate {passphrase,passphrase_confirm} → 201 {fingerprint,uid,download_url,download_token,expires_at}
GET  /api/v1/backups/key/{token}   (armored private key; exactly once, 15 min)
POST /api/v1/backups/key/import {public_key} → {fingerprint,uid}
POST /api/v1/backups/test-connection {offhost_target} → {ok,detail,pinned_fingerprints}
POST /api/v1/backups/run | /backups/verify → 202 {job}
GET  /api/v1/windows | /windows/{name}      POST /api/v1/windows {name,ou?,new_ou?,description,dns_dcs[]} → 201 {machine,script_url,one_liner}
GET  /api/v1/windows/{name}/script/{token}  (join-NAME.ps1 with the one-time password; exactly once)
POST /api/v1/windows/{name}/regenerate | /cancel      DELETE /api/v1/windows/{name}
GET  /api/v1/jobs | /jobs/{id} | /jobs/{id}/events (SSE: `line` events, final `done`)
GET  /api/v1/audit?limit=
```

All types live in `adctl-core::types` so the GUI can share them. Each entry of
`GET /api/v1/hosts` carries `join` (`joined`, `not_joined`, `unreachable`,
`unknown`, `dc_healthy`, `dc_unhealthy`), `join_detail`, `probe` (how it was
determined) and `vars` (the host's effective connection variables, nothing else).

### Organization: OUs, moves, GPO links

Everything here goes through `adctl-server/src/adorg.py`, run inside the
primary DC as `podman exec -i -e ADORG_CMD=… <dc> python3 -c <script>` on
SamDB/ldb: arguments travel in the environment only (no shell, nothing from
the user in argv), and one JSON document comes back. DNs are *relative to the
domain* (`OU=ProdApps,OU=Servers`, `CN=Users`); `adctl_core::dn` parses,
validates and re-escapes them per RFC 4514 (`, + " \ < > ; =`, leading `#`
or space, trailing space), and ldb validates the final DN again
(`ldb.Dn.validate()`, only `OU=`/`CN=` components). New OU *names* are stricter
than DN syntax (`validate::ou_name`): none of those characters, no `/`.

- **Tree.** All `organizationalUnit` objects plus the top-level built-in
  containers. `system` = `isCriticalSystemObject` or not an OU (`CN=Users`,
  `CN=Computers`, `CN=Builtin`, `CN=System`, `OU=Domain Controllers`, …);
  `protected` = the *Protect object from accidental deletion* ACE (deny
  Everyone `SD`+`DT`). Both are shown and never renamed, moved or deleted;
  the checks are in the script, so the API cannot bypass them. Objects may be
  created in / moved into OUs, `CN=Users` and `CN=Computers` only.
- **Delete** is a plain `ldb.delete` after a one-level search found nothing:
  never recursive.
- **OU picker.** Every create form has an *Organizational unit* select plus
  *…or create a new OU inside it* (`ou` + `new_ou`; macro
  `templates/partials/ou_picker.html`, works without JS). Defaults are service
  settings: `ADCTL_USERS_OU` (`CN=Users`), `ADCTL_GROUPS_OU` (`CN=Users`),
  `ADCTL_LINUX_OU` (`OU=Linux,OU=Computers`), `ADCTL_WINDOWS_OU`
  (`OU=Windows,OU=Computers`), `ADCTL_TEAMS_OU` (`OU=Teams`),
  `ADCTL_MAIL_DOMAIN` (the AD domain), `ADCTL_LINUX_JOIN_ACCOUNT`
  (`svc-linux-join`), `ADCTL_WINDOWS_JOIN_ACCOUNT` (`svc-win-join`).
- **Linux computer OUs.** The role joins into `ad_computer_ou`
  (`adcli join --domain-ou`). adctl writes that variable itself: per host
  (the *OU for the computer account* picker of *Add lab container* and *Add
  machine over SSH* → host variable in `hosts.yml`) and per inventory group
  (*Servers → Where Linux machines join* → the group's `vars:` in
  `hosts.yml`, `adctl_core::inventory::set_group_var`, committed at once).
  Choosing or creating an OU for Linux machines applies the create-computer
  delegation for `svc-linux-join` (the two ACEs of
  `admin/adctl/assets/seed_join_delegation.py`) to that OU; Windows OUs get
  the same for `svc-win-join`. Renaming or moving such an OU rewrites the
  affected `ad_computer_ou` values. Example flow "an OU `ProdApps` for the
  Linux servers": help page *Organization and OUs → An OU for Linux servers*.
- **Moves** are `ldb.rename` of each object inside one transaction; built-in
  objects (RID < 1000, critical, DC accounts, builtin-local groups) are
  refused. sAMAccountName, SID, uid/gid, memberships and keytabs do not
  depend on the DN, so SSSD, `adcli testjoin` and the Windows secure channel
  are unaffected (tested: smoke `client4`, acceptance B12, pilot).
- **GPO links.** `adctl_core::gplink` parses and serialises `gPLink`
  (`[LDAP://<gpo dn>;<0-3>]…`, 1 = link disabled, 2 = enforced). Link, unlink
  and the two flags rewrite exactly that attribute of the OU (or the domain
  root); nothing in SYSVOL changes (smoke compares a checksum of every SYSVOL
  file). GPO objects are listed from `CN=Policies,CN=System`; creating and
  editing GPOs stays in GPMC, and the UI says so.
- **Distribution lists and the policy.** `policy::validate_file_with_lists`
  rejects a policy that names a distribution list (form edits and
  `PUT /policy`); the Group permissions pages flag one that got in by other
  means. Lists hold users and groups; mail contacts are not supported.

### In-app help and the tour video

The Help pages are Markdown files in `admin/adctl-server/docs/*.md`, compiled
into the binary with `include_str!` and rendered once at start-up with
`pulldown-cmark` (`adctl-server/src/docs.rs`). Only our own Markdown is
rendered and raw HTML in it is downgraded to text, so the output needs no
sanitiser and stays inside the strict CSP (no inline scripts or styles).
Headings get slug ids (`/help/how-to#create-a-user`) that the page headers'
**?** links and the sidebar TOC use; a unit test checks that every `/help/…`
link in the pages points at an existing page and anchor.

**Tour video.** The tour is a narrated screen recording with captions,
produced offline by three scripts in `admin/tests/`:

| Step | Script | Produces |
|---|---|---|
| 1 | `tour-narration.json` | the script: one scene per entry with the on-screen caption, the spoken line (`narration`, also the transcript and the caption cue) and an optional `say` override for the TTS engine (acronyms spelled out, "adctl" said as "A D control") |
| 2 | `tour-audio.js synth` | one WAV per scene with [Piper](https://github.com/OHF-Voice/piper1-gpl) TTS, two-pass `loudnorm` to −16 LUFS, 48 kHz mono, plus `narration/durations.json` |
| 3 | `tour-video.js` | the raw recording with Playwright's `recordVideo` (1280×720, light theme, alice; captions and a cursor highlight are injected into the recording context only, with `bypassCSP`, never into the product). A scene starts (caption shown, start time noted) just before the click that leads to its page, so the voice leads the picture, and the next scene may start only after the narration clip + 0.5 s; the scene start times are written to `timing.json`. The demo user, the membership and the SSH key it installed on client2 are removed at the end |
| 4 | `tour-audio.js check --offset` | measures when the first caption appears in the recording (Playwright starts the video slightly before the script clock) and stores the offset in `timing.json` |
| 5 | `tour-audio.js mux` | places each clip at its scene start, adds a very quiet synthesized pad (five low sines with slow tremolo, low-passed, −26 dB under the voice; `TOUR_MUSIC=0` leaves it out), encodes VP9 (`-crf 34`) + Opus (56 kb/s mono) and writes `adctl-tour.vtt` (one cue per scene) from the same timeline |
| 6 | `tour-audio.js check` | sync check: the caption region of the frames 0.5 s before and after every scene start must differ (the caption changes exactly there; a steady page differs by < 1), and the voice RMS in the second after each scene start must be well above the RMS just before it (silence); a frame per scene is saved to `frames/` for a look |

Voice: `en_US-ljspeech-high` from the official
[rhasspy/piper-voices](https://huggingface.co/rhasspy/piper-voices) repository
(the repository is MIT-licensed; the training data, LJ Speech, is public
domain; both allow shipping the generated audio in a product). Voices with
non-commercial training data (`hfc_*`, `ryan`) or an unclear licence
(`lessac`, `amy`) were rejected. The venv and the model (≈110 MB) stay outside
the repository:

```sh
python3.12 -m venv /root/tour-tts/venv && /root/tour-tts/venv/bin/pip install piper-tts
mkdir -p /root/tour-tts/voices && cd /root/tour-tts/voices
for f in en_US-ljspeech-high.onnx en_US-ljspeech-high.onnx.json; do
  curl -fLO https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/ljspeech/high/$f; done
cd /path/to/samba-ad
N=/root/.nvm/versions/node/v22.22.2/bin/node; OUT=/tmp/adctl-tour
$N admin/tests/tour-audio.js synth $OUT                      # PIPER_PY / PIPER_VOICE override the paths above
NODE_PATH=/root/FortressBackup/node_modules $N admin/tests/tour-video.js $OUT
$N admin/tests/tour-audio.js check --offset $OUT && $N admin/tests/tour-audio.js mux $OUT && $N admin/tests/tour-audio.js check $OUT
cp $OUT/adctl-tour.webm $OUT/adctl-tour.vtt admin/adctl-server/static/media/ && cp $OUT/poster.png admin/adctl-server/static/media/adctl-tour.png
```

Only `ffmpeg-free` (libvpx-vp9, libopus), Node 22, Playwright and the Piper
PyPI package are used; nothing is downloaded at runtime. The poster is a
Playwright screenshot of the Group permissions page.

| File | Size | Served at |
|---|---|---|
| `admin/adctl-server/static/media/adctl-tour.webm` | 4.1 MB, 131 s, 1280×720, VP9 + Opus/WebM | `/static/media/adctl-tour.webm` (session required, `Range` supported, `media-src 'self'`) |
| `admin/adctl-server/static/media/adctl-tour.vtt` | WebVTT captions, one cue per scene | `/static/media/adctl-tour.vtt` (`text/vtt`, same auth) |
| `admin/adctl-server/static/media/adctl-tour.png` | 1280×720 poster | `/static/media/adctl-tour.png` |

All three are compiled into `adctl-server` (and therefore into the single
`adctl` binary) with `include_bytes!` (`adctl-server/src/media.rs`). That was
the cheaper option: a few MB on a 14 MB installer is acceptable and keeps the
promise that `adctl` ships everything it serves; a 15 MB raw recording would
not have been, which is why the file is re-encoded and a unit test fails the
build above 15 MB. No MP4 is shipped (it would double the embedded size;
WebM plays in every current browser, and the page offers a download link).
The Help "Getting started" page embeds it with `<video controls
preload="metadata" poster=…>`, a `<track kind="captions">` pointing at the
VTT, the download links and a transcript. The transcript is rendered from
`tour-narration.json` (`include_str!`), and a unit test checks that the VTT
carries exactly those lines in order, so neither can drift from the audio.

### Join-state probe

The Servers page decides per host, from the inventory's effective
`ansible_*` connection variables (`all.vars` → group `vars` → host vars, as
Ansible resolves them; `adctl-core::inventory::Connection`):

| Inventory | Probe | Result |
|---|---|---|
| member of `samba_dcs` | `dc-health` in the DC through the configured backend (`podman exec <dc container>`, or `pods/exec` into the DC pod; the DC = the host's short name among `--dc`, or the only one) | `dc_healthy` / `dc_unhealthy`; DCs are never probed as clients |
| `ansible_connection: containers.podman.podman` (the lab's `all.vars`) | `podman exec <ansible_host or name> adcli testjoin --domain=…` | `joined` / `not_joined` / `unreachable` (no such container) |
| `ansible_connection: ssh` (Ansible's default) and/or `ansible_host`, `ansible_port`, `ansible_user`, `ansible_become` — what SSH onboarding writes | `ssh -i state/ssh/id_ed25519 -o UserKnownHostsFile=state/ssh/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes user@host -p port '/usr/sbin/adcli testjoin --domain=…'`, prefixed with `sudo -n` when `ansible_become: true` and the user is not root | `joined`; ssh exit 255 → `unreachable`; `sudo: a password is required` → `unknown` with a hint; otherwise `not_joined` |
| `ansible_connection: local` or any other plugin | none | `unknown` with the reason |

The podman path is never an implicit fallback: a host without the explicit
podman connection is treated as an SSH host (Ansible's own default). Because
`adcli testjoin` reads `/etc/krb5.keytab`, the `ad_client_join` role now
installs `/etc/sudoers.d/40-adctl-join-probe` (`visudo`-validated, 0440) with
exactly one rule, `<ansible_user> ALL=(root) NOPASSWD: /usr/sbin/adcli
testjoin --domain\=<ad_domain>`, when the management user is not root and
`ansible_become` is set (`ad_client_probe_sudo: false` removes it). Nothing
else is granted.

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

## Windows machines

Windows has no SSH and is managed over RDP, so Windows machines are not
Ansible targets and never enter `hosts.yml`. adctl joins them with a
**pre-staged computer account and a one-time machine password**
(`adctl-server/src/windows.rs`, `adwin.py` inside the primary DC, script text
in `adctl-core/src/windows_script.rs` with a golden-file test):

1. *Servers → Add Windows machine*: NetBIOS name (≤ 15 chars, letters/digits/
   dashes, not all digits; stored upper case), OU (default
   `OU=Windows,OU=Computers`, created if missing; the create-computer
   delegation ACEs of the Linux OU are applied for `svc-win-join` if that
   account exists), description, DCs to use as DNS servers. The server runs
   `SamDB.newcomputer` + `SamDB.setpassword` in one transaction with a random
   40-character password passed on stdin; a record goes to
   `<state>/windows.json` (creator, expiry 24 h, `pwdLastSet` after staging,
   download count). Password and download token live in memory only.
2. The detail page offers `join-<NAME>.ps1` **once** (`windows.script_download`
   audited; a second request is `404`; *Regenerate script* sets a new password
   and token). The script: elevation check → DNS client servers of the
   default-route adapter set to the DC IPs (old values recorded) → preflight
   (`_ldap._tcp.dc._msdcs` SRV, TCP 88/389/445/464 per DC, `w32tm /stripchart`
   offset < 300 s) → rename first if the name differs (RunOnce + saved copy
   readable by Administrators/SYSTEM, restart) → join with
   `Win32_ComputerSystem.JoinDomainOrWorkgroup(domain, machinePassword, null,
   null, 0x1|0x40|0x80)` (fallback `Add-Computer -Options
   UnsecuredJoin,PasswordPass`) → `w32time` to `NT5DS` → next steps + restart.
3. Status is read from AD on every page load: `pwdLastSet` changed from the
   staged value or `dNSHostName`/`operatingSystem` set → **joined** (with OS
   version); the DNS A record from the `DomainDnsZones` partition is shown.
   Expired pending accounts are deleted on the next refresh
   (`windows.expire`). **Remove from domain** deletes the account and its A
   records (`samba-tool computer delete`, `samba-tool dns delete … -P`).

A WinRM remote mode is not implemented (see the help page). The Group
permissions page states that the Linux policy does not apply to Windows.

## Backups

`/dcs/backups` manages the backup script's environment file
(`ADCTL_BACKUP_ENV`, `/etc/samba-dc/backup.env` on installed hosts,
`<state>/backup.env` in the lab) and the public-key keyring (`GNUPGHOME`,
default next to the env file):

- **Generate backup key**: passphrase twice (≥ 12 chars, never logged);
  `gpg --quick-gen-key ed25519 cert` + `--quick-add-key cv25519 encr` in a
  temporary home on `/dev/shm` (passphrase on fd 0), public key imported into
  the host keyring, `GPG_RECIPIENT` written, the armored private key held in
  memory under a token for a **one-time download** (15 min), temporary home
  removed (agent killed). `adctl-server/src/gpg.rs` is shared with the
  installer.
- **Use my own public key**: armored text → temporary import → must be a
  public key with a valid encryption subkey → imported, fingerprint shown.
- **Off-host target** `[user@]host:/path`, copied with rsync over SSH using
  adctl's own key (`OFFHOST_SSH_KEY`) and its pinned `known_hosts`
  (`OFFHOST_SSH_OPTS`); **Test connection** pins the host key on first use
  and copies an empty `.adctl-connection-test` marker. Empty target = local
  only, with a persistent *Backups are not copied off-host* badge.
- **Retention** (`KEEP_LOCAL`) and **schedule**: drop-in
  `samba-dc-backup.timer.d/adctl.conf` with the `OnCalendar` time, timer
  enabled/disabled with `systemctl`.
- Status: `last-run.json` written by `samba-dc-backup` (ok/failed, bundle,
  size, off-host result), timer state, bundle list; **Verify newest bundle**
  job (`sha256sum -c` + `gpg --list-packets` key id equals the recipient's
  encryption subkey). A restore test needs the private key and stays a manual
  procedure: `podman/dc-restore-test.sh` (installed as
  `samba-dc-restore-test`).

`podman/dc-backup.sh`: exits 78 with a pointer to the settings page when no
recipient is configured, warns and continues local-only with an empty
`OFFHOST_TARGET`, honours `OFFHOST_SSH_OPTS`, and always writes
`last-run.json`. `admin/tests/backup-script-test.sh` exercises these paths
with a `podman` shim.

## adctl-gui (native desktop app)

`admin/adctl-gui` is the design's step 6: a Rust desktop client (egui/eframe,
OpenGL via glow, X11 or Wayland) that talks only to `/api/v1`. It needs no
access to the DCs, Podman or Ansible and runs on any admin workstation that
can reach `https://10.0.11.14:8443`.

```
admin/adctl-gui/
  src/lib.rs          client library (no egui): client, pin, sse, worker, policy_edit
  src/client.rs       async /api/v1 client: login (cookie + CSRF), all endpoints, SSE job stream
  src/pin.rs          SHA-256 certificate pinning: rustls verifier + pins.json store
  src/sse.rs          server-sent events parser
  src/worker.rs       tokio runtime + channel; the UI thread never blocks
  src/policy_edit.rs  form model of access_policy.yml <-> PolicyFile
  src/main.rs, src/app/*.rs   the egui application (one module per screen)
  tests/live.rs       integration test against the running server (ignored by default)
  screenshots/        headless visual check (Xvfb), admin and viewer runs
```

### Build and run

```sh
cd admin
cargo build --release -p adctl-gui        # target/release/adctl-gui
target/release/adctl-gui [--url https://10.0.11.14:8443] [--user alice]
```

Runtime needs on Linux: libX11/libxkbcommon (or a Wayland compositor) and an
OpenGL driver (`LIBGL_ALWAYS_SOFTWARE=1` works with Mesa's llvmpipe). The
connect dialog asks for server URL, AD user name and password; the password
is sent in the login request and dropped (it is never written anywhere).

**Certificate pinning.** The lab certificate is self-signed, so the GUI does
not use the system trust store at all. On first contact with a `host:port`
it connects once without credentials, shows the SHA-256 fingerprint of the
presented certificate and asks for confirmation; compare it with
`openssl x509 -in admin/state/tls/cert.pem -noout -fingerprint -sha256`.
Confirmed pins are stored in `~/.config/adctl-gui/pins.json` (0600;
`ADCTL_GUI_CONFIG_DIR` overrides the directory). Every later connection must
present exactly that certificate; a different one is refused before any
request is sent, with both fingerprints shown and a "forget pin" button for
a deliberate re-pin after a legitimate certificate change.

### Screens

| Tab | Shows | Admin actions (disabled for viewers) |
|---|---|---|
| Users | name, uid/gid, home, shell, enabled, groups; filter | create (password typed twice), enable/disable, reset password (+ must change), edit home/shell |
| Groups | name, gid, members, description; member list of the selected group | create, add member (pick a user or type a name), remove member |
| Permissions | permissions by group (`GET /api/v1/permissions`): overview table with filter (gid, members, login hosts, sudo level, directories, role; groups missing in AD highlighted) and a detail pane with members, login/sudo/filesystem grants with hosts and the policy keys | (read-only) |
| Policy | sections per inventory group as a form (login groups, sudo rules, directories/ACLs) or raw YAML; effective policy per host | Save (`PUT /policy`, validated server-side), Preview (`--check --diff`), Apply + commit; job output streams into the screen |
| Servers | inventory hosts, join state, effective login groups, last job; **Windows machines** table (pending/joined, OS, DNS, OU) | add a lab container (+ join), join/configure, remove from group; **onboard a real machine over SSH**: scan, host-key fingerprint confirmation, OS detection, python3/preflight results, join job; **Add a Windows machine**: pre-stage, save the one-time join script to `~/Downloads` (0600), copy the run command, regenerate, cancel / remove from domain |
| DCs | per DC health and replication, FSMO owners, backup bundles with age/checksum; **Backup settings**: key, off-host target, schedule, last run, warnings | run backup (only when configured); generate key (private key saved once to `~/Downloads`, 0600), import public key, save target/retention/schedule, test connection, verify newest bundle; run `adposix audit` |
| Jobs | history; live output of the selected job over SSE | |
| Audit | who/what/when/result with filter | |

Server errors (`{"error": ...}`) are shown in the status bar with the HTTP
status, e.g. the AD password policy message on a rejected password or
`carol has read-only access (HTTP 403)` if a viewer manages to trigger a
mutation. A `401` drops back to the connect dialog.

### Tests and evidence

- `cargo fmt`, `cargo clippy -p adctl-gui --all-targets -- -D warnings`
  (clean), `cargo test -p adctl-gui` (14 unit tests: fingerprint parsing and
  store permissions, verifier accept/reject, URL normalisation, cookie and
  error parsing, SSE parser, worker delivery, policy form round trip).
- `cargo test -p adctl-gui --test live -- --ignored --nocapture` drives the
  client library against the running service: probe fingerprint equals
  `state/tls/cert.pem`, wrong pin rejected (`PinMismatch`), bob `403`, alice
  logs in as admin, lists users/groups/directory, creates
  `linux-guitest-<tag>`, adds/removes carol, creates `guitest<tag>`, edits
  home/shell, disables/enables, resets the password, sees the `400` for a
  too-short password and `404` for an unknown user, reads policy/effective/
  hosts/DCs/audit/SSH key, replays a finished job over SSE (line count equals
  the job detail), checks the audit log, logs in as carol (viewer) and gets
  `403` on create group, add member, disable user, preview and backup, and
  verifies logout; the test user and group are deleted with `samba-tool` at
  the end. Passed (10 s).
- Visual check under `Xvfb :99` with the `--autopilot` mode
  (`ADCTL_GUI_URL`, `ADCTL_GUI_USER`, `ADCTL_GUI_PASSWORD_FILE`,
  `ADCTL_GUI_SCREENSHOT_DIR`, `ADCTL_GUI_TRUST_FIRST=1`): the app logs in,
  walks every tab and saves PNGs through egui's screenshot command.
  `screenshots/01-login.png … 08-audit.png` are the admin run,
  `screenshots/viewer/` the same screens as carol with every mutation control
  greyed out and the read-only notice in the status bar.
- After the `/users/{n}/posix` endpoint was added, `adctl-server` was
  rebuilt/restarted and `admin/tests/smoke.sh` re-run: 107 passed, 0 failed.
- 2026-12-03 (login CSRF + join-probe rework): `smoke.sh` 114 passed, 0 failed
  (twice), `cargo test -p adctl-gui --test live -- --ignored` passed; see
  [acceptance-results.md](acceptance-results.md#adctl-tooling).

Not exercised through the GUI itself (only through the API in the smoke
test): the SSH onboarding of a real machine and a policy apply; the GUI
screens for them call the same endpoints the web UI uses.

## Security notes

- **Authentication**: `podman exec -i -e KRB5CCNAME=MEMORY:adctl dc1 kinit
  <user>@REALM` (or the equivalent `pods/exec` with `env KRB5CCNAME=…` on
  Kubernetes) with the password on stdin (memory credential cache, dies with
  the process). Usernames must match `^[a-z_][a-z0-9_.-]{0,31}$` before they
  touch argv. Role from direct membership in the two groups via
  `adposix --json show`. Disabled accounts are rejected.
- **Sessions**: 256-bit random id, server-side map, cookie `HttpOnly; Secure;
  SameSite=Strict`, 30 min idle timeout measured from the last request (the cookie is renewed on every
  response), sessions survive a restart (kept in `sessions.json`, mode 0600, under the
  SHA-256 of the id; the raw id is never written). `GET /login` while logged in
  redirects to the dashboard, so the browser's Back button never shows a login form. CSRF token per session, constant-time compared, required on every
  POST/PUT/DELETE (form field or `X-CSRF-Token`). 5 failed logins per
  user+IP in 5 minutes → `429`.
- **Login CSRF**: `GET /login` issues `adctl_login=<issued>.<nonce>.<HMAC-SHA256>`
  (`Path=/login; HttpOnly; Secure; SameSite=Strict`, 15 min) and puts the
  nonce into the hidden `login_csrf` field; `POST /login` requires a valid,
  unexpired signature and a matching field (constant-time), then clears the
  cookie. The HMAC key is random per process (`ring::hmac`). `POST
  /api/v1/login` is unchanged for `adctl-gui` and scripts: JSON body only.
- **Join probes over SSH** use the same key, pinned `known_hosts`,
  `StrictHostKeyChecking=yes`, `BatchMode=yes` and fixed remote strings as the
  onboarding flow; the domain is validated before it is interpolated.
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
- **Privilege**: with the podman backend the server runs as root on the DC host
  (it needs `podman exec` and the Ansible venv); on Kubernetes it runs as uid
  65532 in its own namespace with no capabilities and an RBAC Role that allows
  exec into the two DC pods only ([kubernetes.md](kubernetes.md#admin-web-app)).
  The unit applies `NoNewPrivileges`, `RestrictRealtime`,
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
  HTML login without / with a wrong pre-session token refused, with the token
  accepted, API login with a form body `415`,
  missing CSRF (`403`), rate limit (`429`); create group + user, membership,
  verification with `adposix show` and `id` on client1, disable/enable,
  password reset verified with `kinit` (old password rejected), AD password
  policy error surfaced; policy edit → preview → apply → commit → sssd.conf on
  client3 → SSH login of the new user to client3 allowed → revert; lab
  container `client4` added and joined via the API; SSH onboarding of
  `client4` at `10.0.11.2` as a non-root sudo user (fingerprint check, key
  install, Rocky/dnf detection, 3 preflight checks, join with `become`,
  `adcli testjoin`), after which the Servers API reports `joined` with
  `probe: ssh onboard@10.0.11.2:22` (i.e. `sudo -n adcli testjoin` through the
  role-installed sudo rule, verified by hand with adctl's key and known_hosts),
  `unreachable` while sshd on client4 is stopped, and the lab containers report
  `probe: podman exec <name>`; Debian detection on client2 over SSH; backup job
  producing a new encrypted bundle; audit log completeness and absence of
  every password in logs; logout invalidates the session.

- 2026-12-03 (group permissions, in-app help, tour video): `smoke.sh` 155
  passed, 0 failed; `cargo test` (core 24, server 11, gui 14, adctl 25) and the
  GUI live test pass; `ui-shots.js` sweep of 15 admin + 7 viewer pages
  (desktop + phone, light + dark) reports no overflow, no console errors, no
  failed requests, all phone targets ≥ 44 px; see
  [acceptance-results.md](acceptance-results.md#adctl-group-permissions-in-app-help-tour-video-2026-12-03).

- 2026-12-03 (narrated tour video): `smoke.sh` 161 passed, 0 failed,
  including the new checks that the served video carries VP9 + Opus streams
  (ffprobe on the downloaded bytes), is 100–180 s long, and that the WebVTT
  captions are served as `text/vtt` behind the session; `cargo test -p
  adctl-server` 12 passed (incl. the captions-match-the-narration test);
  `ui-shots.js` sweep (104 screenshots) reports no overflow, no console
  errors, no failed requests; `tour-audio.js check` finds all 16 scenes in
  sync (caption change at every scene start, voice onset within the next
  second). Lab left clean: demo user, membership, client2 key and pinned host
  key removed.

Not done: SUSE end-to-end test, a real external machine joining the lab
domain (see the lab limitation above).
