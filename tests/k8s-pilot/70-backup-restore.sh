#!/bin/bash
# Backup + isolated restore check on the cluster.
#  1. run the backup CronJob once (encrypted to the public key in Secret samba-backup-pubkey)
#  2. fetch the newest bundle from the backup PVC, verify its sha256, decrypt it ON THE
#     CONTROLLER with the private key (secrets/gnupg; the private key never enters the cluster)
#  3. restore it as a NEW DC "DCR" in namespace samba-ad-restore-test (deny-all NetworkPolicy,
#     cluster network only, emptyDir volumes), start Samba there and compare with production
#  4. prove isolation, then delete the namespace
set -euo pipefail
. "$(dirname "$0")/env.sh"
export GNUPGHOME=$PILOT_DIR/secrets/gnupg
NS=samba-ad RNS=samba-ad-restore-test
work=$PILOT_DIR/tmp/restore; rm -rf "${work:?}"; mkdir -p "$work"; chmod 700 "$work"
log() { printf '%s restore-test: %s\n' "$(date -u +%FT%TZ)" "$*"; }

job=backup-manual-$(date +%s)
k -n $NS create job --from=cronjob/samba-backup "$job" >/dev/null
k -n $NS wait --for=condition=complete --timeout=10m "job/$job" >/dev/null
k -n $NS logs "job/$job" | grep 'samba-dc-backup:\|Backup succeeded\|recipient'

log "fetch the newest bundle from the backup PVC (reader pod, read-only mount)"
k apply -f - >/dev/null <<Y
apiVersion: v1
kind: Pod
metadata: {name: backup-reader, namespace: $NS, labels: {app.kubernetes.io/name: samba-dc-ops}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: reader
      image: $(grep -m1 -o 'docker.io/alpine/kubectl[^ ]*' "$PILOT_DIR/manifests/ops/backup.yaml")
      command: [sleep, "600"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: backup, mountPath: /backup, readOnly: true}]
  volumes: [{name: backup, persistentVolumeClaim: {claimName: samba-backup, readOnly: true}}]
Y
k -n $NS wait --for=condition=ready pod/backup-reader --timeout=3m >/dev/null
bundle=$(k -n $NS exec backup-reader -- sh -c 'ls -1t /backup/samba-dc-*.tar.gpg | head -1')
k -n $NS exec backup-reader -- cat "$bundle" > "$work/$(basename "$bundle")"
k -n $NS exec backup-reader -- cat "$bundle.sha256" > "$work/$(basename "$bundle").sha256"
k -n $NS delete pod backup-reader --wait=false >/dev/null
(cd "$work" && sha256sum -c "$(basename "$bundle").sha256")
file "$work/$(basename "$bundle")" | sed "s#$work/##"

log "decrypt on the controller (private key stays here)"
gpg --batch --quiet --decrypt "$work/$(basename "$bundle")" | tar -C "$work" -xf -
cat "$work/deployment-info.txt"
[[ -s $work/ad-backup.tar.bz2 ]]

log "restore as DCR in the isolated namespace $RNS"
k delete namespace $RNS --ignore-not-found >/dev/null
k apply -f /root/samba-ad-k8s/manifests/ops/restore-test/restore-test.yaml 2>&1 | grep -v Warning
k -n $RNS wait --for=condition=ready pod/restore-test --timeout=3m >/dev/null
R() { k -n $RNS exec -i restore-test -- "$@"; }
R sh -c 'cat > /restore/ad-backup.tar.bz2' < "$work/ad-backup.tar.bz2"
R dc-entrypoint restore < /dev/null 2>&1 | tail -3
R sh -c 'samba -D && for i in $(seq 1 60); do dc-health >/dev/null 2>&1 && break; sleep 3; done; dc-health' < /dev/null

q_sid='b=$(ldbsearch -H /var/lib/samba/private/sam.ldb -s base -b "" defaultNamingContext 2>/dev/null | awk "/^defaultNamingContext/{print \$2}"); ldbsearch -H /var/lib/samba/private/sam.ldb -s base -b "$b" objectSid 2>/dev/null | awk "/^objectSid/{print \$2}"'
dst_sid=$(R sh -c "$q_sid" < /dev/null)
src_sid=$(k -n $NS exec samba-dc-dc1-0 -c samba -- sh -c "$q_sid")
log "domain SID restored=$dst_sid production=$src_sid"
[[ -n $dst_sid && $dst_sid == "$src_sid" ]] || { echo "SID MISMATCH"; exit 1; }
R sh -c 'samba-tool domain info 127.0.0.1 | sed "s/^/  /"; samba-tool fsmo show | cut -d, -f1-2 | sed "s/^/  fsmo: /"; adposix audit | tail -1; host -t SRV _ldap._tcp.'"$DOMAIN"' 127.0.0.1 | tail -1' < /dev/null
dst_users=$(R sh -c 'samba-tool user list | sort | tr "\n" " "' < /dev/null)
src_users=$(k -n $NS exec samba-dc-dc1-0 -c samba -- sh -c 'samba-tool user list | sort | tr "\n" " "')
log "users restored:   $dst_users"
log "users production: $src_users"
[[ $dst_users == "$src_users" ]] || { echo "USER LIST MISMATCH"; exit 1; }
R sh -c 'samba-tool user show alice | grep -i "uidNumber\|gidNumber"' < /dev/null
q_gpo='ls "$(testparm -s --section-name=sysvol --parameter-name=path 2>/dev/null)"/*/Policies | sort | tr "\n" " "'
dst_gpo=$(R sh -c "$q_gpo" < /dev/null); src_gpo=$(k -n $NS exec samba-dc-dc1-0 -c samba -- sh -c "$q_gpo")
log "GPO folders restored:   $dst_gpo"
log "GPO folders production: $src_gpo"
[[ -n $dst_gpo && $dst_gpo == "$src_gpo" ]] || { echo "SYSVOL MISMATCH"; exit 1; }
# documented post-restore step (docs/backup-restore.md): rebuild SYSVOL ACLs from AD, then verify
R sh -c 'samba-tool ntacl sysvolreset && samba-tool ntacl sysvolcheck && echo "  sysvolreset + sysvolcheck ok"' < /dev/null
log "isolation (NetworkPolicy deny-all; pod IP $(k -n $RNS get pod restore-test -o jsonpath='{.status.podIP}') on the cluster network):"
for t in "$DC1_IP 389" "$DC2_IP 389" "$LAN_GW 53" "10.43.0.1 443"; do
  set -- $t
  r=$(R sh -c "timeout 3 bash -c '</dev/tcp/$1/$2' 2>/dev/null && echo REACHABLE || echo blocked" < /dev/null)
  echo "  restore-test -> $1:$2 $r"; [[ $r == blocked ]] || { echo "ISOLATION FAILURE"; exit 1; }
done
if [[ ${1:-} != --keep ]]; then k delete namespace $RNS >/dev/null; log "namespace $RNS deleted"; fi
rm -rf "${work:?}"
echo RESTORE-OK
