#!/bin/bash
# Export the K8s adctl app's CURRENT access policy for the NixOS client:
#   GET /api/v1/policy (webadmin) -> temporary inventory (group_vars/all/access_policy.yml)
#   -> ansible/playbooks/export-nixos-policy.yml (same effective_access_policy filter the
#   Ansible roles use) -> nixos/policy/adk8s-production.json.
# Exit 0 and "unchanged" when the committed file already matches the app's policy.
set -euo pipefail
. "$(dirname "$0")/env.sh"
out=$REPO/nixos/policy/adk8s-production.json
inv=$CL_DIR/tmp/pol-inv; rm -rf "$inv"; mkdir -p "$inv/group_vars/all"
[[ $(alogin) == 200 ]] || { echo "webadmin login failed"; exit 1; }
api GET /api/v1/policy > "$CL_DIR/tmp/policy.json"; [[ $CODE == 200 ]] || { echo "GET policy -> $CODE"; exit 1; }
python3 -c 'import json,sys,yaml; d=json.load(open(sys.argv[1])); yaml.safe_dump({"access_policy": d["policy"]["access_policy"]}, open(sys.argv[2],"w"), sort_keys=False)' \
  "$CL_DIR/tmp/policy.json" "$inv/group_vars/all/access_policy.yml" 2>/dev/null \
  || "$REPO/.venv/bin/python" -c 'import json,sys,yaml; d=json.load(open(sys.argv[1])); yaml.safe_dump({"access_policy": d["policy"]["access_policy"]}, open(sys.argv[2],"w"), sort_keys=False)' \
       "$CL_DIR/tmp/policy.json" "$inv/group_vars/all/access_policy.yml"
printf 'all:\n  children:\n    linux_clients:\n      children:\n        production: {}\n' > "$inv/hosts.yml"
tmpout=$CL_DIR/tmp/adk8s-production.json
(cd "$REPO/ansible" && ../.venv/bin/ansible-playbook -i "$inv/hosts.yml" playbooks/export-nixos-policy.yml \
   -e nixos_groups=production -e "out=$tmpout" >/dev/null)
if cmp -s "$tmpout" "$out"; then echo "unchanged: $out matches the app's policy"; else cp "$tmpout" "$out"; echo "updated: $out"; git -C "$REPO" diff --stat -- "$out"; fi
