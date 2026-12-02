# Kubernetes deployment (phase D)

> **Status:** manifests written after the Podman pilot passed in the lab. They
> are rendered (`k8s/render.py`) and strictly schema-validated against
> Kubernetes 1.33 (`kubernetes-validate --strict`), but **not run on a
> cluster**. Validate on a staging cluster before use.

## Layout

```
k8s/base/            namespace (PSA privileged), Multus NetworkAttachmentDefinition, PDB,
                     dc-statefulset.yaml (template for ONE DC identity)
k8s/dc1, k8s/dc2/    one overlay per DC identity: name suffix, LAN IP, hostname, node, image digest
k8s/jobs/            provision-dc1 / join-dc2 one-shot Jobs (+ their PVCs)
```

## Design rules (from the brief) and how they map

| Rule | Implementation |
|---|---|
| One independently provisioned DC identity per workload | one StatefulSet per DC (`samba-dc-dc1`, `samba-dc-dc2`), each `replicas: 1`; data created by its own Job (`provision`/`join`) |
| Never scale a provisioned DC by replicas | `replicas: 1` + annotation; `updateStrategy: OnDelete`; adding capacity = new overlay + join Job |
| Stable addressing | Multus macvlan secondary interface with a static LAN IP per DC; `hostname`, `hostAliases` |
| No HTTP ingress / generic LB hiding DC identities | no Service, Ingress or LoadBalancer at all; clients use AD DNS SRV records pointing at each DC's own IP |
| Persistent storage | per-DC RWO PVC on a block-backed ext4/xfs class (init container probes xattrs/ACLs) |
| Node separation | required node affinity `samba-ad/dc-node=<dc>` + required pod anti-affinity |
| Readiness for health | `readinessProbe: dc-health` |
| No destructive liveness | no `livenessProbe` |
| Minimum privileges | same capability set as Podman; `privileged: false`, `allowPrivilegeEscalation: false`, seccomp RuntimeDefault |
| Secrets out of manifests | admin password Secret created imperatively from stdin, mounted only into the Job, deleted afterwards |
| No dependency on cluster DNS | `dnsPolicy: None`, nameservers = DC IPs |

## Cluster dependencies

- **Multus** + the `macvlan` and `static` CNI plugins on the DC nodes. The
  parent interface (`LAN_PARENT_IFACE`) must be on the LAN/VLAN where the DC
  IPs live. With macvlan the node itself can't reach the pod's LAN IP.
- **Storage class** with xattr + POSIX ACL support (local PV / LVM / Ceph RBD /
  cloud block disks with ext4/xfs). NFS, CephFS and SMB classes are not
  suitable.
- **Pod Security Admission:** the `samba-ad` namespace must be `privileged`
  because of `SYS_ADMIN`. Nothing else should run in it.
- **Node labels:** `kubectl label node <n1> samba-ad/dc-node=dc1`, `<n2> … =dc2`
  (two different physical nodes).
- Nodes' time synced (no `SYS_TIME` in the pod).
- NetworkPolicy doesn't cover Multus interfaces. Filter AD ports on OPNsense
  ([network-and-firewall.md](network-and-firewall.md)).

## Procedure

```bash
# 0. replace placeholders: IPs, LAN_PARENT_IFACE, gateway, storage class, image digest
kubectl apply -k k8s/base
# 1. first DC
kubectl -n samba-ad create secret generic samba-admin-password --from-file=samba_admin_password=/dev/stdin
kubectl apply -f k8s/jobs/provision-dc1.yaml
kubectl -n samba-ad wait --for=condition=complete --timeout=15m job/provision-dc1
kubectl apply -k k8s/dc1
kubectl -n samba-ad wait --for=condition=ready pod/samba-dc-dc1-0 --timeout=10m
# 2. second DC (same secret: Domain Admin credentials)
kubectl apply -f k8s/jobs/join-dc2.yaml
kubectl -n samba-ad wait --for=condition=complete --timeout=15m job/join-dc2
kubectl -n samba-ad delete secret samba-admin-password
kubectl apply -k k8s/dc2
# 3. checks
kubectl -n samba-ad exec samba-dc-dc1-0 -- samba-tool drs showrepl --summary
kubectl -n samba-ad exec samba-dc-dc1-0 -- dc-health
```

`kubectl kustomize k8s/dc1` (or `k8s/render.py k8s/dc1`) shows the final manifest.

## Operations

- Restart a DC deliberately: `kubectl -n samba-ad delete pod samba-dc-dc1-0`.
  The PVC keeps the identity, and the entrypoint never re-provisions.
- Backups: `kubectl exec samba-dc-dcX-0 -- samba-tool domain backup offline
  --targetdir=/var/lib/samba/.backup-staging`, then copy out and encrypt with
  the same flow as `podman/dc-backup.sh`. Run this from an admin host or a
  CronJob with namespaced `pods/exec` RBAC limited to these pod names. Not
  automated in-cluster yet.
- SYSVOL sync: same script logic with `kubectl exec` instead of `podman exec`.
- Migration Podman ↔ Kubernetes: never move a data volume between them. Join
  a new DC on the other platform, transfer FSMO roles, then demote the old DC.
