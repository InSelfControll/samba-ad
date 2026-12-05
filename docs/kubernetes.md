# Kubernetes deployment (phase D)

> **Status: tested on a real cluster** (2026-12-04). A new domain
> `ADK8S.INTERNAL` was provisioned and joined on a two-node k3s cluster with
> exactly the manifests in `k8s/`, and every design rule below was checked
> against the running cluster: [tests/results/k8s-pilot-2026-12-04.md](../tests/results/k8s-pilot-2026-12-04.md)
> (37 checks, 0 failures; backup + isolated restore `RESTORE-OK`). The scripts
> that built and verified the pilot are in `tests/k8s-pilot/`.

Tested versions: Kubernetes **v1.37.3+k3s1** (containerd 2.3.7, flannel +
`local-path`), nodes Rocky Linux 9.9 with SELinux **enforcing**
(`k3s-selinux 1.6`, `container-selinux 2.250`), Multus **v4.3.2** (thin
plugin, pinned by digest), CNI plugins `containernetworking-plugins 1.9.1`
(`macvlan`, `static`, `tuning`), DC image `localhost/samba-ad-dc:4.22.11-deb13u1-r2`
referenced by digest.

## Layout

```
k8s/base/            namespace (PSA privileged), one NetworkAttachmentDefinition per DC,
                     PodDisruptionBudget, ValidatingAdmissionPolicy (replicas <= 1)
k8s/dc-template/     the StatefulSet template for ONE DC identity (not applied on its own)
k8s/dc1, k8s/dc2/    one kustomize overlay per DC identity: name suffix, LAN IP, hostname,
                     node, image digest
k8s/jobs/            provision-dc1 / join-dc2 one-shot Jobs (+ their PVCs)
k8s/ops/             ServiceAccount+Role (pods/exec on the DC pods only), SYSVOL-sync
                     CronJob, encrypted backup CronJob, restore-test/ namespace
k8s/admin/           the adctl web admin for this domain: its own namespace (PSA restricted),
                     ServiceAccount + Roles (exec on the two DC pods, backup CronJob read),
                     macvlan LAN address, PVC, seed ConfigMap, Deployment  ("Admin web app" below)
```

## Design rules (from the brief) and how they map

| Rule | Implementation | Verified by |
|---|---|---|
| One independently provisioned DC identity per workload | one StatefulSet per DC (`samba-dc-dc1`, `samba-dc-dc2`), each `replicas: 1`; data created by its own Job (`provision`/`join`) | `identity`, `reprovision` |
| Never scale a provisioned DC by replicas | `replicas: 1`, `updateStrategy: OnDelete`, **and** `ValidatingAdmissionPolicy samba-dc-single-replica` (CEL, GA since 1.30) that rejects `replicas > 1` on any StatefulSet in the namespace, including `kubectl scale`/HPA through the scale subresource | `replicas`: `kubectl scale --replicas=2` and a `patch` to 3 are both `Forbidden` |
| Stable addressing | the DC pod's **only** network is a Multus macvlan attachment (`v1.multus-cni.io/default-network`) with a static LAN IP, fixed MAC and IPv6 off; `hostname`, `hostAliases` | `dns`, `node-reboot`: same IP and MAC after pod and node restarts |
| No HTTP ingress / generic LB hiding DC identities | no Service, Ingress or LoadBalancer at all (k3s installed with `--disable traefik --disable servicelb`); clients use AD DNS SRV records pointing at each DC's own IP | `pods`, `dns` |
| Persistent storage | per-DC RWO PVC on a block-backed class; `storage-check` init container probes `user.*`/`security.NTACL` xattrs and POSIX ACLs and fixes the state-dir mode | `storage` |
| Node separation | required node affinity `samba-ad/dc-node=<dc>` + required pod anti-affinity on `kubernetes.io/hostname`; PDB `minAvailable: 1` | `separation`: cordoned node → DC stays Pending; a second DC-labelled pod cannot co-schedule |
| Readiness for health | `readinessProbe: dc-health` | `pods` |
| No destructive liveness | no `livenessProbe`, no `startupProbe` | `pods` |
| Minimum privileges | same 11 capabilities as Podman, `privileged: false`, `allowPrivilegeEscalation: false`, seccomp RuntimeDefault | `security`: `CapEff=0x2405fb`, `NoNewPrivs=1`, `date -s` refused |
| Secrets out of manifests | admin password Secret created imperatively from stdin, mounted only into the Jobs, deleted afterwards; backup public key in a Secret; nothing in logs | `provision`/`join` logs grep clean |
| No dependency on cluster DNS | `dnsPolicy: None`, nameservers = the DC IPs (own IP first) | `failover` |
| Host time | nodes run chrony; the pod has no `SYS_TIME`, `chronyd -x` only serves NTP (signed) | `ntp`, `security` |

## Cluster dependencies

- **Multus** + the `macvlan`, `static` and `tuning` CNI plugins on the DC
  nodes. The parent interface (`LAN_PARENT_IFACE`) must be on the LAN/VLAN
  where the DC IPs live. **The node itself cannot reach the DC IP of a pod on
  the same node** (macvlan isolation; verified) — it reaches the other node's
  DC, and the LAN reaches both. Nodes must therefore not use their own DC
  pod as resolver; a `kubectl exec` is the way to talk to it from its node.
  On k3s, Multus needs the k3s paths and the extra plugin directory
  (`tests/k8s-pilot/cluster/multus-k3s.yaml`: `--multus-kubeconfig-file-host`,
  `--additional-bin-dir=/usr/libexec/cni`, hostPaths under
  `/var/lib/rancher/k3s`).
- **Storage class** with xattr + POSIX ACL support (local PV / LVM / Ceph RBD /
  cloud block disks with ext4/xfs). NFS, CephFS and SMB classes are not
  suitable. Tested: k3s `local-path` on xfs. The PVC is pinned to the node that
  first bound it, which is what the node affinity requires anyway.
- **Pod Security Admission:** the `samba-ad` namespace must be `privileged`
  because of `SYS_ADMIN`. Nothing else should run in it (the ops CronJobs run
  as uid 65532 without capabilities, but share the namespace for RBAC
  scoping). Expect `Warning: would violate PodSecurity "baseline:latest"` on
  apply: that is the `warn: baseline` label doing its job.
- **Node labels:** `kubectl label node <n1> samba-ad/dc-node=dc1`, `<n2> … =dc2`
  (two different physical nodes).
- **Nodes' time synced** (no `SYS_TIME` in the pod).
- **NetworkPolicy does not cover the Multus interface** of the DC pods. Filter
  AD ports on the router/firewall ([network-and-firewall.md](network-and-firewall.md)).
  NetworkPolicy *is* used (and must be enforced by the cluster CNI) for the
  restore-test namespace, which sits on the cluster network.
- **Image by digest:** the nodes must resolve `<name>@sha256:<manifest digest>`.
  With a registry that is automatic. Without one (`ctr images import` of a
  `podman save` archive) the import creates only the tag; add the digest
  reference with `ctr -n k8s.io images tag <name>:<tag> <name>@sha256:<digest>`
  (`tests/k8s-pilot/20-load-image.sh`; the digest is `skopeo inspect
  oci-archive:<file>`, which differs from the Podman image ID).
- **Time to converge:** after a DC pod restart the peer keeps reporting its
  last failed inbound pull until the next replication cycle; `drs showrepl`
  returned to `[ALL GOOD]` on both DCs after 4–5 minutes every time
  (measured 240–269 s). Do not treat that window as a failure.

## Procedure

```bash
# 0. replace placeholders: IPs (192.0.2.10/.11), gateway (192.0.2.1), realm/domain/NetBIOS,
#    LAN_PARENT_IFACE, storage class (local-xfs), BACKUP_STORAGE_CLASS, image digest,
#    KUBECTL_IMAGE (pinned kubectl image for the CronJobs), the "mac" fields in the NADs
#    (tests/k8s-pilot/30-render.sh does exactly this for the pilot)
kubectl label node <n1> samba-ad/dc-node=dc1; kubectl label node <n2> samba-ad/dc-node=dc2
kubectl apply -k k8s/base
# 1. first DC
kubectl -n samba-ad create secret generic samba-admin-password --from-file=samba_admin_password=/dev/stdin
kubectl apply -f k8s/jobs/provision-dc1.yaml
kubectl -n samba-ad wait --for=condition=complete --timeout=15m job/provision-dc1
kubectl -n samba-ad delete job provision-dc1          # frees the DC's MAC/IP on the node
kubectl apply -k k8s/dc1
kubectl -n samba-ad wait --for=condition=ready pod/samba-dc-dc1-0 --timeout=10m
# 2. second DC (same secret: Domain Admin credentials)
kubectl apply -f k8s/jobs/join-dc2.yaml
kubectl -n samba-ad wait --for=condition=complete --timeout=15m job/join-dc2
kubectl -n samba-ad delete job join-dc2
kubectl -n samba-ad delete secret samba-admin-password
kubectl apply -k k8s/dc2
kubectl -n samba-ad wait --for=condition=ready pod/samba-dc-dc2-0 --timeout=10m
# 3. operations (SYSVOL sync every 15 min, nightly encrypted backup)
gpg --armor --export <backup key> | kubectl -n samba-ad create secret generic samba-backup-pubkey --from-file=backup.pub.asc=/dev/stdin
kubectl apply -k k8s/ops
# 4. checks
kubectl -n samba-ad exec samba-dc-dc1-0 -- samba-tool drs showrepl --summary
kubectl -n samba-ad exec samba-dc-dc1-0 -- dc-health
dig @<dc1 ip> _ldap._tcp.<domain> SRV      # from a LAN machine: both DCs listed
```

`kubectl kustomize k8s/dc1` (or `k8s/render.py k8s/dc1`) shows the final
manifest. Seed POSIX identities and the delegated join account the same way as
on Podman, through `kubectl exec … adposix` (`tests/k8s-pilot/50-seed.sh`).

## Operations

- **Restart a DC deliberately:** `kubectl -n samba-ad delete pod samba-dc-dc1-0`.
  The PVC keeps the identity, and the entrypoint never re-provisions
  (verified: same domain SID, DSA objectGUID, invocationId, machine objectGUID;
  `created_by=provision` marker untouched). A node reboot has the same effect.
- **Stop a DC without deleting it:** `kubectl scale sts samba-dc-dcX --replicas=0`
  (0 is allowed by the admission policy, 2 is not).
- **Re-running a provision/join Job against existing data** fails safely twice
  over: while the DC runs, the Job pod cannot even start (its fixed MAC/IP is
  in use on the node); with the DC stopped, the entrypoint exits 66
  (`refusing to provision over an existing domain`) and `backoffLimit: 0`
  stops retries.
- **SYSVOL sync** (`k8s/ops/sysvol-sync.yaml`): CronJob every 15 minutes,
  same logic as `podman/sysvol-sync.sh` — finds the PDC emulator among
  `DC_PODS`, pushes `sysvol` with `kubectl exec` tar pipes to every other DC,
  then `ntacl sysvolreset` + `sysvolcheck` on the peer. A peer whose
  `.sysvol-sync.sha256` matches is skipped. Run it on demand with
  `kubectl -n samba-ad create job --from=cronjob/samba-sysvol-sync sync-now`.
  Verified with a GPO created by `samba-tool gpo create` on dc1: the GPO
  folder appeared on dc2 and `bob` (ordinary user) lists it over Kerberos on
  both DCs.
- **Backups** (`k8s/ops/backup.yaml`): nightly CronJob; `samba-tool domain
  backup offline` runs inside the DC pod and the bundle is **encrypted inside
  the pod** to the public key from Secret `samba-backup-pubkey` (GnuPG,
  throw-away keyring in `/tmp`), streamed to the `samba-backup` PVC with a
  `.sha256`, retention `KEEP`. The private key is never in the cluster. The
  PVC is not an off-site copy: use a class on other storage for it (encrypted
  bundles may live on NFS/object storage) and/or pull the bundles out
  (`tests/k8s-pilot/70-backup-restore.sh` shows a read-only reader pod).
- <a name="restore-test"></a>**Restore test** (`k8s/ops/restore-test/`):
  a throw-away namespace with a **deny-all NetworkPolicy**, a DC pod on the
  cluster network only (no LAN attachment), emptyDir volumes. Decrypt the
  bundle off-cluster, stream `ad-backup.tar.bz2` into the pod, run
  `dc-entrypoint restore` (`NEW_SERVER_NAME=DCR`), start `samba`, then
  compare with production: same domain SID, same user list, same GPO folders,
  all FSMO roles seized by DCR, `ntacl sysvolreset && sysvolcheck` clean, and
  prove isolation (no TCP to either DC, the gateway or the API server; a
  control pod without the policy *does* reach the DC). Delete the namespace
  afterwards. Scripted end to end in `tests/k8s-pilot/70-backup-restore.sh`.
- **Migration Podman ↔ Kubernetes:** never move a data volume between them.
  Join a new DC on the other platform, transfer FSMO roles, then demote the
  old DC.

## Pitfalls found on the real cluster (all fixed in `k8s/`)

1. **Secondary attachment is wrong for a DC.** With the LAN as an extra
   interface (`k8s.v1.cni.cncf.io/networks`) the pod also has a pod-network
   address, which Samba binds and registers in AD DNS. The DC pods now use
   `v1.multus-cni.io/default-network` so the macvlan attachment *replaces*
   the cluster network: one interface, one address.
2. **IPv6 autoconfiguration leaked into DNS.** A macvlan interface on a LAN
   with router advertisements got a global IPv6 address and Samba registered
   an AAAA record for it. The NAD chains the `tuning` plugin with
   `net.ipv6.conf.IFNAME.disable_ipv6=1`.
3. **Random MAC per pod restart** left stale ARP entries for the DC IP on LAN
   neighbours. Each NAD pins a MAC (`02:00` + the IPv4 address in hex).
4. **IPAM "static" takes addresses in the NAD, one NAD per DC** (the earlier
   `ips` in the pod annotation only works for secondary attachments).
5. **kustomize layout:** real `kubectl kustomize` refuses `resources:
   [../base/dc-statefulset.yaml]` (file outside the overlay); the template
   moved to `k8s/dc-template/` with its own kustomization.
6. **Image by digest without a registry** needs the explicit digest reference
   in containerd (see dependencies).
7. **Multus on k3s** needs the k3s CNI directories and the extra plugin
   directory; the stock manifest's `/opt/cni/bin` and `/etc/cni/net.d` are
   wrong there.
8. **`sysvolcheck` after `gpo create`** fails on the source DC too (Samba's
   known loose GPO ACL check); the sync job runs `sysvolreset` before
   `sysvolcheck` on peers, and the restore procedure does the same.
9. **Backup GnuPG keyring** must not live under `/var/lib/samba`, or
   `samba-tool domain backup offline` includes it in the bundle. It is in
   `/tmp` of the DC pod.

Not an issue: `subPath` mounts, capabilities under containerd, SELinux
enforcing on the nodes (0 AVCs involving the DC containers), PSA warnings,
probes, cgroup limits, `hostAliases`.

## Admin web app

> **Status: deployed and verified on the pilot cluster** (2026-12-05):
> [tests/results/k8s-pilot-adctl-2026-12-05.md](../tests/results/k8s-pilot-adctl-2026-12-05.md),
> `tests/k8s-pilot/84-admin-verify.sh`.

The same `adctl` web admin that manages a Podman-hosted domain
([admin-app.md](admin-app.md)) runs **inside the cluster** for a
Kubernetes-hosted domain: `https://<admin LAN IP>:8443` (pilot:
`https://10.0.11.2:8443`), login with an AD account that is a member of
`linux-identity-admins` (read-write) or `linux-identity-viewers` (read-only),
and the whole feature set — dashboard, Users, Groups/lists, Organization
(OUs, teams, GPO links), Policy, Group permissions, Servers (join state, SSH
onboarding, Windows join script), Domain controllers (health, replication,
FSMO, backups), Jobs, Audit, Help.

### Architecture

```
 browser ──https──▶ 10.0.11.2:8443  net1 (macvlan, fixed IP+MAC)  ┐
                                                                    │ pod adctl (ns samba-ad-admin, uid 65532,
 adk8s-client ◀──ssh (ansible, probes)── 10.0.11.2                 │ no caps, read-only rootfs)
                                                                    │   /var/lib/adctl  = PVC adctl-state
 API server ◀──https (ServiceAccount token)── eth0 (cluster net) ──┘   (repo+inventory git, audit, jobs, TLS, SSH key)
      │ pods/exec  (RBAC: samba-dc-dc1-0, samba-dc-dc2-0 only)
      ▼
 samba-dc-dc1-0 / samba-dc-dc2-0 (ns samba-ad): adposix, samba-tool, kinit, dc-health, python helpers
      │ batch: cronjobs/samba-backup get, jobs get/list/create, pods list, pods/log get
      ▼
 Backups page = the k8s/ops backup CronJob and its Jobs; "Run backup now" = a Job from its template
```

- **Execution backend.** `adctl-server` has an abstraction for "run this
  argv inside DC *n*" with two implementations: `podman exec` (Podman hosts,
  unchanged) and the Kubernetes `pods/exec` subresource over a websocket
  (`kube-rs`; `ADCTL_BACKEND=kubernetes`, `ADCTL_K8S_NAMESPACE`,
  `ADCTL_K8S_CONTAINER`, `ADCTL_DCS` = pod names). There is **no kubectl
  binary in the image**: the pod authenticates to the API server with its
  ServiceAccount token (outside a cluster, `$KUBECONFIG` works the same).
  Environment variables for a command become `env K=V … argv` inside the
  pod; secrets stay on stdin; the exit code comes from the exec `Status`.
  Details: [admin-app.md, "Execution backends"](admin-app.md#execution-backends-adctl_backend).
- **The app never talks LDAP/Kerberos to the DC IPs itself.** Every AD
  operation, including the login `kinit`, is a command inside a DC pod. That
  is why the macvlan host-isolation issue does not matter here: the pod
  needs the API server (cluster network) and SSH to the Linux clients (LAN),
  not the DCs' LAN addresses. Clients talk to the DCs as before.
- **Own namespace `samba-ad-admin`**, Pod Security `restricted`. Nothing is
  added to the DC namespace except a Role + RoleBinding; its design rules
  (no Service/Ingress/LB for the DCs, `replicas <= 1`, nothing else running
  there) stay as they are. The NodePort/LoadBalancer question is moot: the
  admin UI gets a LAN address of its own (below) — the "no LB hiding DC
  identities" rule is about DC traffic anyway.
- **Reachability: a second Multus macvlan interface** (`k8s/admin/network-
  attachment.yaml`, annotation `k8s.v1.cni.cncf.io/networks`), static IP
  outside the DHCP pool with a fixed MAC (`02:00` + IPv4 hex), IPv6 off —
  the same mechanism and conventions as the DCs, so the address is as stable
  as theirs and there is no NodePort to remember. Unlike the DCs the LAN is
  *added*: `eth0` stays on the cluster network (API server via the service
  IP, cluster DNS), the pod's default route stays there, and only the LAN
  subnet plus the explicit `routes` in the NAD (other VLANs your browsers
  come from, via the LAN gateway) leave through `net1`. Never add a route
  that covers the pod/service CIDRs (10.42/10.43 on k3s). Alternatives
  considered: NodePort (k3s has no servicelb here; an odd port, ties the URL
  to a node address) and `hostPort` (same). Known limitation: a node cannot
  reach the macvlan address of a pod running on that node — irrelevant for
  browsers, remember it when curling from a node.
- **State on PVC `adctl-state`** (any RWO class; no xattr needs):
  `repo/` (the Ansible tree refreshed from the image on every start + the
  inventory, git-initialised, `adctl-server` commits into it), `state/`
  (audit log, job logs, TLS cert/key, SSH key, pinned `known_hosts`),
  `home/`. Deployment strategy `Recreate`: one pod at a time (RWO volume,
  fixed MAC/IP).
- **Seed instead of installer.** `admin/deploy/k8s/entrypoint.sh` does what
  `adctl install` does for `/var/lib/adctl`: inventory `hosts.yml` created
  once from ConfigMap `adctl-seed` (then owned by the administrators and the
  app), `domain.yml` regenerated from the seed on every start,
  `access_policy.yml`/`login_messages.yml` from the example inventory when
  missing. The two files the roles read as secrets (`join_password`,
  `breakglass_hash`) come from Secret `adctl-ansible-secrets`, created
  imperatively from files/stdin, mounted read-only — never in a manifest.
- **Onboarding Linux machines** works exactly as on a host: the pod has its
  own ed25519 key (generated on first start into the PVC), scans and pins
  the host key, installs its key with a one-time password (stdin/tmpfs),
  runs the client playbook from the image's pinned Ansible venv
  (`ansible-core 2.21.7`, `ansible.posix 2.2.2`, `community.general 14.1.0`)
  with `ad_dc_ips`/realm of this domain from `domain.yml`. Join-state probes
  of SSH hosts use the same key and `known_hosts`. The management user on
  the client needs passwordless sudo for the *later* unattended policy
  previews/applies (as a cloud image's default user has); the join itself
  takes a one-time sudo password.
- **Backups.** `ADCTL_K8S_BACKUP_CRONJOB=samba-backup`: the Backups page
  shows the `k8s/ops` CronJob (schedule, suspended, retained runs with the
  bundle name/size/recipient from each Job's pod log; next run computed for a
  daily schedule) and *Run backup now* creates a Job from the CronJob's
  template (`cronjob.kubernetes.io/instantiate: manual`, annotation
  `samba-ad/started-by=<user>`, TTL 30 days) and follows its log as an adctl
  job. Key, schedule, retention and off-host copy are **read-only** there
  (`kubectl apply -k k8s/ops` changes them); the bundle list is "bundles of
  the retained Jobs", not a listing of the backup PVC (no pod of the admin
  namespace mounts it) — `kubectl -n samba-ad get jobs` and the reader pod of
  `tests/k8s-pilot/70-backup-restore.sh` show the volume. The bundles stay in
  the cluster: still not an off-site copy.

### RBAC (`k8s/admin/rbac.yaml`), verified with `kubectl auth can-i --as=system:serviceaccount:samba-ad-admin:adctl`

| In namespace `samba-ad` | Allowed | Why |
|---|---|---|
| `pods` get, `pods/exec` create+get | **only** `samba-dc-dc1-0`, `samba-dc-dc2-0` (`resourceNames`) | every AD operation is a command in a DC |
| `cronjobs` get | only `samba-backup` | Backups page |
| `jobs` get/list/create | all Jobs of the namespace | list the backup runs, Run backup now |
| `pods` list, `pods/log` get | namespace-wide | find the backup Job's pod and read its log (`list` cannot be limited by `resourceNames`; it is metadata only and carries no exec right) |
| everything else (secrets, delete/patch/create pods, statefulsets, other namespaces, cluster-wide, nodes) | **no** | |

Add a pod name to both `resourceNames` lists when a DC identity is added.
The pod runs as uid 65532 with `CapEff 0`, `NoNewPrivs 1`, a read-only root
filesystem, `/tmp` and `/dev/shm` as tmpfs (one-time secret files), seccomp
`RuntimeDefault`; the namespace enforces `restricted`.

### Build and load the image (`admin/deploy/k8s/`)

```bash
cd admin && cargo build --release -p adctl              # the single adctl binary (adctl serve)
admin/deploy/k8s/build.sh                                # podman build -> localhost/adctl:0.1.0-r1 (335 MB)
tests/k8s-pilot/82-admin-load-image.sh localhost/adctl:0.1.0-r1   # no registry: ctr import + digest tag on both nodes
```

The Containerfile starts from the DC image's pinned Debian 13 base, installs
`python3 python3-venv openssh-client git ca-certificates tini`, a venv from the
fully pinned `requirements.txt`, the two collections at fixed versions, the
repository's `ansible/` tree (roles, playbooks, filters, example inventory),
the `adctl` binary and the entrypoint/wrapper/askpass scripts; `tini` is PID 1
so a pod stops on SIGTERM in seconds. The build context is assembled in
`admin/target/k8s-context` (the multi-GB `target/` never reaches the builder).
With a registry: push and put the digest into `deployment.yaml`; without one,
the digest reference is added in containerd exactly as for the DC image.

### Deploy (what `tests/k8s-pilot/83-admin-deploy.sh` does)

```bash
# placeholders in k8s/admin: 192.0.2.2 (admin IP) + MAC, 192.0.2.10/.11 (DC IPs), 192.0.2.1 (gateway),
# 198.51.100.0/24 (extra route), AD.EXAMPLE.COM/ad.example.com/EXAMPLE, LAN_PARENT_IFACE,
# ADMIN_STORAGE_CLASS, the image digest
kubectl apply -f k8s/admin/namespace.yaml
kubectl -n samba-ad-admin create secret generic adctl-ansible-secrets \
    --from-file=join_password=<file> --from-file=breakglass_hash=<file>
kubectl apply -k k8s/admin
kubectl -n samba-ad-admin rollout status deploy/adctl
# accounts: adposix group ensure linux-identity-admins / -viewers, users as members (tests/k8s-pilot/81-admin-users.sh)
```

Open `https://<admin IP>:8443/` (self-signed certificate: its names are the
bind address, `localhost`, the pod name and the `ADCTL_PUBLIC_URL` host).

### Troubleshooting

- `kubectl -n samba-ad-admin logs deploy/adctl`: the entrypoint lines
  (inventory seeded, git), then `adctl-server: … backend kubectl -n samba-ad
  exec samba-dc-dc1-0 -c samba`. `kubernetes client configuration: … not
  found` = no ServiceAccount token (the Deployment mounts it with
  `automountServiceAccountToken: true`; the SA itself has it off).
- Login fails for everyone / DCs page says *pods "…" is forbidden* → RBAC:
  `kubectl auth can-i create pods/samba-dc-dc1-0 --subresource=exec -n
  samba-ad --as=system:serviceaccount:samba-ad-admin:adctl` must say `yes`.
- A DC shows *unhealthy* with `Internal error occurred: … container not
  found/not running` → the pod is restarting; it turns healthy again on its
  own (verified by deleting `samba-dc-dc2-0` with the app open). Replication
  `[ALL GOOD]` returns after the next cycle (4–5 min, see above).
- Page unreachable at the LAN IP: `kubectl -n samba-ad-admin exec deploy/adctl
  -- ip -br a` must show `net1` with the address; `ping` from a LAN host (not
  from the node running the pod: macvlan isolation); `kubectl get
  network-attachment-definitions -n samba-ad-admin`; Multus logs in
  `kube-system`.
- Onboarding stops at *confirm* with `sudo: a password is required`, or a
  policy preview fails with *Missing sudo password* → the management user on
  the client has no passwordless sudo (see Onboarding above).
- *Backups are not available: CronJob … forbidden/not found* → `kubectl
  apply -k k8s/ops` and the `adctl-backup` Role.
- The pod was deleted/recreated: same TLS certificate, SSH key, audit log,
  job history and inventory (PVC); sessions are gone (by design): log in
  again.

## Clients of the K8s domain

> **Status (2026-12-05): every pilot client is a member of ADK8S.INTERNAL**:
> [tests/results/k8s-clients-2026-12-05.md](../tests/results/k8s-clients-2026-12-05.md).
> The old Podman pilot domain ADPILOT.INTERNAL is shut down.

| VM | IP | OS | How it is managed |
|---|---|---|---|
| adpilot-rocky, adpilot-u24, adpilot-u26, adk8s-client | .5, .35, .36, .31 | Rocky 9.9, Ubuntu 24.04, Ubuntu 26.04, Rocky 9.9 | app inventory group `production` |
| adpilot-ubuntu, adpilot-suse | .6, .33 | Ubuntu 20.04, openSUSE Leap 15.6 | app inventory group `staging` |
| adnix-client | .32 | NixOS 25.11 | native module (`nixos/pilot/configuration.nix`), not Ansible |
| adpilot-win10, adpilot-win10b | .12, .28 | Windows 10 Pro | app *Add Windows machine* (one-time script), `OU=Windows,OU=Computers` |

Scripts (`tests/k8s-pilot/clients/`, settings in `env.sh`; passwords only from the
git-ignored `tests/k8s-pilot/secrets/`, on stdin or in request bodies):

| Script | Does |
|---|---|
| `leave-adpilot.sh NAME IP` | takes a Linux machine out of another domain: lists files owned by AD ids (the domains number the same names differently), moves old AD homes and `/srv/app` test data aside (no chown), drops sudo markers/time stamps and krb5 caches named by old uids, removes keytab/SSSD state, revokes the old app's SSH key, FQDN + DNS → the DC pods per distribution (NetworkManager, netplan + networkd drop-in ignoring RA DNS, SUSE netconfig), disables cloud-init |
| `onboard.sh NAME [GROUP]` (`ADDR=` for fixed addresses) | the app's SSH onboarding over the API: management user `onboard` (NOPASSWD sudo, one-time password), start → fingerprints compared with the VM's own keys → confirm (key, OS detection, preflight) → join job → Servers API `joined` |
| `20-export-nix-policy.sh`, `nix-join.sh [NAME] [IP]` | NixOS: export the app's policy to `nixos/policy/adk8s-production.json`; after `nixos/pilot/deploy.sh switch` deliver the join password at run time and start `samba-ad-join.service` |
| `win-move.sh VM NAME` | Windows over the qemu guest agent: validate the local admin, unjoin the old domain, DNS → DC pods, app pre-stage + one-time script (downloaded once), run, reboot, `nltest /sc_verify` |
| `checks.sh NAME GROUP` | per-host checks (join state in the app, only ADK8S referenced, ids, logins incl. key login of a disabled user, sudo, `/srv/app` ACLs, login message, SELinux/AppArmor, break-glass) |
| `fleet-checks.sh [apply] [revoke] [failover] [unreachable]` | policy apply ×2 (`changed=0`), Revoke now, DC pod deletion (never scaling), each DC made unreachable from the clients |
| `win-rdp-check.sh VM IP [USER]` | RDP login of a domain user (xfreerdp under Xvfb, `/from-stdin`) checked on the machine (quser, 4624) |
| `mkclient.sh`, `mknix.sh`, `retire-duplicate.sh` | create a fresh cloud-image client / NixOS image VM (not needed for the moved VMs); retire a VM: app remove-host, computer + DNS A via the app's `adwin.py` in the dc1 pod, `virsh shutdown` |

Lessons:

- **A deleted DC pod is back on its IP in ~4 s** (StatefulSet + fixed macvlan IP/MAC), so
  "delete the pod" hardly tests client failover. Make the DC unreachable *from the
  client* instead (`fleet-checks.sh unreachable`): all Linux clients and both Windows
  machines kept working through the other DC (Windows: `nltest /sc_reset` → other DC,
  Group Policy applied from it).
- **ansible-core in the image must stay < 2.19** while Ubuntu 20.04 (Python 3.8) clients
  exist (image r7: 2.18.20 with community.general 11.x).
- Ubuntu clients need the router's IPv6 RDNSS ignored (networkd drop-in), otherwise
  resolved can ask a resolver that does not know the AD zone.
- Moving a host between domains changes the numeric ids behind the same names: never
  chown blindly; move the old data aside and let the policy recreate ownership/ACLs.
- Windows GPO *content* needs a Domain Admin; the K8s domain's Administrator secret is
  deleted after provisioning, so GPO editing is an RSAT task for an admin (the app only
  links GPOs).
