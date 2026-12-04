#!/bin/bash
# "Step 0: replace placeholders" of docs/kubernetes.md for the pilot: copy k8s/ to
# manifests/ with the pilot's values substituted, and ship the copy to the server node
# (kubectl runs there). manifests/ is committed: it is exactly what was applied.
set -euo pipefail
. "$(dirname "$0")/env.sh"
IMG=$(cat "$PILOT_DIR/tmp/image-ref")           # localhost/samba-ad-dc@sha256:…
KUBECTL_IMG='docker.io/alpine/kubectl:1.37.3@sha256:266a17d072fcee990846c7058d5c4857c73c3f6aec1f33a12036aea2b597e0df'
out=$PILOT_DIR/manifests
rm -rf "${out:?}"; mkdir -p "$out"
cp -r "$REPO"/k8s/{base,dc-template,dc1,dc2,jobs,ops} "$out"/
find "$out" -type f -name '*.yaml' -print0 | xargs -0 sed -i \
  -e "s#02:00:c0:00:02:0a#02:00:0a:00:0b:09#" -e "s#02:00:c0:00:02:0b#02:00:0a:00:0b:fe#" \
  -e "s#192\.0\.2\.10\b#$DC1_IP#g" -e "s#192\.0\.2\.11\b#$DC2_IP#g" \
  -e "s#192\.0\.2\.1\b#$LAN_GW#g" -e "s#192\.0\.2\.0/24#10.0.11.0/24#g" \
  -e "s#ad\.example\.com#$DOMAIN#g" -e "s#AD\.EXAMPLE\.COM#$REALM#g" \
  -e "s#value: EXAMPLE\b#value: $NETBIOS#g" \
  -e "s#LAN_PARENT_IFACE#eth0#g" -e "s#local-xfs#local-path#g" \
  -e "s#registry\.example\.com/infra/samba-ad-dc@sha256:REPLACE_WITH_DIGEST#$IMG#g" \
  -e "s#newName: registry\.example\.com/infra/samba-ad-dc#newName: ${IMG%@*}#" \
  -e "s#digest: sha256:REPLACE_WITH_DIGEST#digest: ${IMG#*@}#" \
  -e "s#KUBECTL_IMAGE#$KUBECTL_IMG#g" -e "s#BACKUP_STORAGE_CLASS#local-path#g"
if grep -rn 'example\|192\.0\.2\|REPLACE_WITH\|LAN_PARENT' "$out"; then echo "placeholders left" >&2; exit 1; fi
tar -C "$PILOT_DIR" -cf - manifests | vssh root@$N1 'rm -rf /root/samba-ad-k8s && mkdir -p /root/samba-ad-k8s && tar -C /root/samba-ad-k8s -xf -'
echo "rendered to $out and copied to $N1:/root/samba-ad-k8s/manifests"
