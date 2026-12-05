#!/bin/bash
# Deploy the adctl web admin for the K8s-hosted domain (k8s/admin) on the pilot cluster:
# render the placeholders into manifests/admin (committed: exactly what was applied),
# create the Secret with the two files the Ansible roles read (stdin only), apply, wait.
#   web UI: https://10.0.11.2:8443 (macvlan attachment on vlan11; log in as webadmin/webviewer,
#   passwords in secrets/user_webadmin / secrets/user_webviewer, see 81-admin-users.sh)
set -euo pipefail
. "$(dirname "$0")/env.sh"
ADMIN_IP=${ADMIN_IP:-10.0.11.2}
IMG=$(cat "$PILOT_DIR/tmp/adctl-image-ref")           # localhost/adctl@sha256:…
out=$PILOT_DIR/manifests/admin
rm -rf "${out:?}"; mkdir -p "$out"
cp -r "$REPO"/k8s/admin/* "$out"/
hex=$(printf '%02x:%02x:%02x:%02x' ${ADMIN_IP//./ })
find "$out" -type f -name '*.yaml' -print0 | xargs -0 sed -i \
  -e "s#02:00:c0:00:02:02#02:00:$hex#" \
  -e "s#192\.0\.2\.2\b#$ADMIN_IP#g" -e "s#192\.0\.2\.10\b#$DC1_IP#g" -e "s#192\.0\.2\.11\b#$DC2_IP#g" \
  -e "s#192\.0\.2\.1\b#$LAN_GW#g" -e "s#198\.51\.100\.0/24#10.0.0.0/16#g" \
  -e "s#ad\.example\.com#$DOMAIN#g" -e "s#AD\.EXAMPLE\.COM#$REALM#g" \
  -e "s#DC=ad,DC=example,DC=com#DC=adk8s,DC=internal#g" -e "s#ad_netbios: EXAMPLE\b#ad_netbios: $NETBIOS#g" \
  -e "s#LAN_PARENT_IFACE#eth0#g" -e "s#ADMIN_STORAGE_CLASS#local-path#g" \
  -e "s#registry\.example\.com/infra/adctl@sha256:REPLACE_WITH_DIGEST#$IMG#g"
if grep -rn 'example\|192\.0\.2\|198\.51\|REPLACE_WITH\|LAN_PARENT\|ADMIN_STORAGE' "$out" | grep -v "kustomization.yaml:.*#"; then echo "placeholders left" >&2; exit 1; fi
tar -C "$PILOT_DIR/manifests" -cf - admin | vssh root@$N1 'mkdir -p /root/samba-ad-k8s/manifests && rm -rf /root/samba-ad-k8s/manifests/admin && tar -C /root/samba-ad-k8s/manifests -xf -'
k apply -f "/root/samba-ad-k8s/manifests/admin/namespace.yaml"
# the two secret files the roles read, from the git-ignored secrets dir, via stdin (never argv)
if ! k -n samba-ad-admin get secret adctl-ansible-secrets >/dev/null 2>&1; then
  python3 - "$PILOT_DIR/secrets/join_password" "$PILOT_DIR/secrets/breakglass_hash" <<'PY' | k -n samba-ad-admin apply -f - >/dev/null
import base64, json, sys
d = {k: base64.b64encode(open(p, 'rb').read()).decode() for k, p in (("join_password", sys.argv[1]), ("breakglass_hash", sys.argv[2]))}
print(json.dumps({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "adctl-ansible-secrets", "namespace": "samba-ad-admin"}, "type": "Opaque", "data": d}))
PY
  echo "secret adctl-ansible-secrets created"
fi
k apply -k /root/samba-ad-k8s/manifests/admin
k -n samba-ad-admin rollout status deploy/adctl --timeout=5m
k -n samba-ad-admin get pods -o wide
echo "open https://$ADMIN_IP:8443/ (users: webadmin = admin, webviewer = viewer; passwords in secrets/)"
