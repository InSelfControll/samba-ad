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
