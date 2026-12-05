# adctl web admin for the Kubernetes-hosted domain — 2026-12-05

The `adctl` web admin now runs **inside the k3s pilot cluster** for the domain
`ADK8S.INTERNAL` (DC pods `samba-dc-dc1-0` 10.0.11.9 and `samba-dc-dc2-0`
10.0.11.254, client VM `adk8s-client` 10.0.11.31), with the same pages and API
as the Podman lab (`https://10.0.11.14:8443`) and the VM pilot
(`https://10.0.11.7:8443`). Design and operations: [docs/kubernetes.md, "Admin
web app"](../../docs/kubernetes.md#admin-web-app); the backend abstraction:
[docs/admin-app.md](../../docs/admin-app.md#execution-backends-adctl_backend).

| Item | Value |
|---|---|
| URL | **https://10.0.11.2:8443/** (vlan11; macvlan attachment of the pod, MAC `02:00:0a:00:0b:02`, fixed IP outside the DHCP pool) |
| Accounts | `webadmin` (member of `linux-identity-admins`, read-write), `webviewer` (`linux-identity-viewers`, read-only); passwords in the git-ignored `tests/k8s-pilot/secrets/user_webadmin` and `secrets/user_webviewer` (`81-admin-users.sh`) |
| Namespace / pod | `samba-ad-admin` (PSA `restricted`), Deployment `adctl` (1 replica, Recreate), uid 65532, `CapEff 0`, read-only rootfs |
| Image | `localhost/adctl:0.1.0-r1` = `localhost/adctl@sha256:16fb2584…` (335 MB: pinned Debian 13 base of the DC image, `adctl` binary, ansible-core 2.21.7 venv, ansible.posix 2.2.2, community.general 14.1.0, openssh-client, git, tini), built with `admin/deploy/k8s/build.sh`, loaded with `tests/k8s-pilot/82-admin-load-image.sh` (ctr import + digest tag, no registry) |
| Manifests | `k8s/admin/` (kustomize); rendered copy that was applied: `tests/k8s-pilot/manifests/admin/` (`83-admin-deploy.sh`) |
| Secrets | `adctl-ansible-secrets` (`join_password`, `breakglass_hash`) created from files on stdin; nothing secret in any manifest, ConfigMap or env |
| State | PVC `adctl-state` (local-path): repo+inventory (git), audit log, job logs, TLS cert, SSH key, known_hosts |
| Verification | `tests/k8s-pilot/84-admin-verify.sh` — **134 PASS, 0 FAIL** (run 3, `logs/84-admin-verify-run3.log`; runs 1–2 found two test-script bugs and the sudo note below); logs `tests/k8s-pilot/logs/84-admin-verify*.log` |

## What was built

1. **Execution backend abstraction** in `adctl-server` (`backend.rs`,
   `kube.rs`): `Backend::run(dc, argv, env, stdin, timeout)` with the
   unchanged `podman exec` implementation and a Kubernetes one using the
   `pods/exec` subresource over a websocket (kube-rs 5, k8s-openapi v1_37,
   rustls/ring — no kubectl binary, no aws-lc). Env → `env K=V … argv` inside
   the pod, secrets on stdin, exit code from the exec `Status`
   (`NonZeroExitCode` → code; "command not found"/"container not running" →
   stderr + `code None`). Everything that touches a DC goes through it: login
   `kinit`, `adposix` (users/groups/members/show/audit), `samba-tool`
   (setpassword, `drs showrepl`, `fsmo show`), `dc-health`, `adlist.py`,
   `adrepl.py` (replicate now / revoke-now DC step), `adorg.py` (OUs, teams,
   moves, GPO links, lists), `adwin.py`. Selected with `ADCTL_BACKEND`,
   `ADCTL_K8S_NAMESPACE`, `ADCTL_K8S_CONTAINER`; DC names are pod names.
2. **Backups from the CronJob** (`kube_backup.rs`): status, retained runs and
   their bundles parsed from the Job pod logs; *Run backup now* = a Job from
   the CronJob template followed through the API (`Step::Dynamic`); settings
   read-only (`managed_by`). `ADCTL_PUBLIC_URL` for links/certificate behind
   the attachment.
3. **Container image** (`admin/deploy/k8s/`): Containerfile, pinned
   `requirements.txt`, `entrypoint.sh` (seeds the inventory from ConfigMap
   `adctl-seed` into the PVC once, refreshes roles on every start, git), the
   Ansible wrapper, `build.sh`.
4. **Manifests** `k8s/admin/`: namespace, ServiceAccount + two Roles/RoleBindings
   in `samba-ad` (exec/get on the two DC pods by `resourceNames`; backup
   CronJob get, Jobs get/list/create, pods list, pods/log get), NAD
   (macvlan secondary interface, static IP/MAC, IPv6 off, extra route
   10.0.0.0/16 via the LAN gateway for other VLANs), PVC, seed ConfigMap,
   Deployment.
5. **Pilot scripts** `tests/k8s-pilot/81-…85-`: accounts, image load,
   render+apply, verification.

Unit tests (`cargo test`, workspace): command construction and env/NUL
validation (`backend.rs`), exit-status mapping with the exact `Status`
objects the pilot API server returned (`kube.rs`), config parsing of the new
options, backup-log parsing, cron → time/next run, Job-from-CronJob copy,
job recognition (`kube_backup.rs`). `cargo fmt`, `cargo clippy --all-targets
-D warnings` and `cargo test` clean. The Podman lab (`https://10.0.11.14:8443`,
rebuilt binary, `systemctl restart adctl`) and the VM pilot still serve the
login page and accept a login (the podman backend is the unchanged argv).

## Verification on the real cluster (`84-admin-verify.sh`)

Three runs: run 1 (130/4) and run 2 (132/2) failed only on test-script
issues (a `pipefail` on a non-zero `adposix show`, the admission-policy
message match, the replication-convergence window right after run 1's DC pod
deletion) and on the client's `onboard` user lacking passwordless sudo for the
later policy preview; run 3 after the fixes: **134 passed, 0 failed**.

| Area | Checks | Evidence (run 3) |
|---|---|---|
| Auth | unauthenticated API 401 / page 303; `webadmin` → admin, `webviewer` → viewer; `bob` (no adctl group) 403; wrong password 401; disabled `frank` 401; viewer mutation 403; no CSRF 403 | login = `kinit` inside `samba-dc-dc1-0` through `pods/exec`, role from `adposix --json show` |
| Pages | 20 admin pages and 9 viewer pages → 200 (dashboard, users, groups, organization ×2, policy, permissions ×2, teams, teams/new, servers, onboard, windows/new, dcs, backups, jobs, audit, help ×3); DCs page lists both pods and `[ALL GOOD]`; Backups page "Managed by Kubernetes", no key/off-host forms; viewer pages carry no write forms | |
| Identity | create user (201) → `uidNumber ≥ 200000` and `kinit` with that password in the DC pod; duplicate 409; set password (stdin) → new password works, old refused; short password 400; create group; add member → `replicated to dc2.adk8s.internal` and dc2 already shows the membership; disable → `kinit` refused; enable; create OU with the `svc-linux-join` delegation; create team (OU + groups + list), team page; delete team/OU/member/group; `samba-tool user delete` cleanup (adctl has no user deletion by design); `adposix audit` ok | 29 checks |
| Policy | policy readable, group permissions report | |
| SSH onboarding | `onboard` user prepared on adk8s-client (chpasswd on stdin, NOPASSWD sudo); start → 3 host-key fingerprints, matching the client's ed25519 key; confirm → key installed, `rocky`/`dnf`, sudo, preflight 3/3; join → inventory written, playbook from the pod succeeded (`git commit … adk8s-client added via adctl by webadmin` in the PVC repo); `adcli testjoin` OK; Servers API/page: **joined**, probe `ssh onboard@10.0.11.31:22`, login groups `linux-login-all, linux-login-production`; policy preview job (`--check --diff`) `PLAY RECAP … failed=0`; narrow join-probe sudoers rule installed | 16 checks |
| DCs / backups | both pods healthy, `replication_ok` on both (after waiting out the convergence window of the previous run's DC restart), 7 FSMO roles; Backups API from the CronJob: configured, `02:17` daily, runs listed; settings edit → 400; **Run backup now** → Job `adctl-backup-…` created in `samba-ad` (annotation `samba-ad/started-by=webadmin`), `Backup succeeded`, `encrypted bundle samba-dc-dc1-…tar.gpg (1.6M)`; new bundle listed (`1677722` bytes); Jobs and Audit pages show the run | |
| Resilience: app pod | `kubectl delete pod` → new pod rolled out, page answers; **same TLS certificate** (`4C:78:A2:7F:…`), audit log kept (same line count, this run's entries present), old session 401, re-login ok, same SSH key, job history present, adk8s-client still probed joined | |
| Resilience: DC pod | `kubectl delete pod samba-dc-dc2-0` with the app open → DCs API reports dc2 unhealthy (`Internal error … failed to exec in container`), DCs page and dashboard still 200, dc1 healthy; dc2 Ready again → healthy; app pod `restartCount 0` | |
| RBAC (`kubectl auth can-i --as=system:serviceaccount:samba-ad-admin:adctl`) | exec into `samba-dc-dc1-0`/`-dc2-0` **yes**; exec into other pods of `samba-ad`, a backup Job pod, `kube-system`, `default`, `samba-ad-admin` **no**; secrets (both namespaces, cluster-wide) **no**; delete/patch/create pods, patch statefulsets, delete jobs **no**; pods in `default`, cluster-wide list, nodes **no**; `cronjobs/samba-backup` get yes, `cronjobs/samba-sysvol-sync` no; jobs create yes; pods list / pods/log get yes | full `--list` in the log |
| Secrets hygiene | none of: web users' passwords, join password, smoke user's two passwords, one-time onboarding password in the pod log, ConfigMaps, Deployment, audit, job logs, inventory; no password in the Deployment env; no `/dev/shm/adctl-*` left; pod uid 65532, `CapEff 0`, `NoNewPrivs 1`, read-only rootfs; namespace PSA `restricted` | |
| DC namespace rules | no Service/Ingress in `samba-ad`; `ValidatingAdmissionPolicy samba-dc-single-replica` present and `scale --replicas=2` still denied (replicas stay 1); both StatefulSets at 1; DC pods keep 10.0.11.9/.254; the admin app has no Service/Ingress/NodePort either | |


## Not done / notes

- The bundle list on Kubernetes is derived from the retained backup Jobs
  (CronJob history limit 3 + manual Jobs for 30 days), not from the backup
  PVC, which no pod of the admin namespace mounts; `kubectl -n samba-ad get
  jobs` and the reader pod of `70-backup-restore.sh` show the volume.
- *Verify newest bundle* (checksum + key id) is a host-only feature; on
  Kubernetes the Backups page does not offer it (the bundle is on the backup
  PVC). The isolated restore test remains `70-backup-restore.sh`.
- Browser screenshots (`ui-shots.js`) and `admin/tests/smoke.sh` were not run,
  per instruction; the browser paths were exercised with HTTP GETs of every
  page with a session cookie and the JSON API.
- `pods list` in `samba-ad` cannot be restricted by `resourceNames`
  (Kubernetes RBAC); it is granted namespace-wide, read-only, to find the
  backup Job's pod. Exec stays limited to the two DC pods (verified).
- The management user used for onboarding (`onboard` on adk8s-client) has
  passwordless sudo, as a cloud image's default user has; without it the later
  unattended policy preview/apply fails with *Missing sudo password* (seen in
  the first run, documented in kubernetes.md troubleshooting). This is a
  property of the product on every platform, not of the Kubernetes backend.
- No registry in the pilot: the image is imported into containerd by hand on
  both nodes and referenced by digest (same as the DC image).
