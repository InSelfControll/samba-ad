#!/bin/bash
# Retire one of the duplicate adk8s-* client VMs once the EXISTING pilot VM it stood in
# for is joined to ADK8S.INTERNAL (the user's decision: move the old VMs, no new ones):
#   1. refuse unless the counterpart is "joined" in the app (Servers API);
#   2. remove the duplicate from the app's inventory (DELETE /api/v1/hosts/NAME?group=G,
#      the Servers page's remove action) if it is there;
#   3. delete its AD computer account and DNS A records in ADK8S with the app's own DC
#      helper (admin/adctl-server/src/adwin.py, ADWIN_CMD=delete, run inside the dc1 pod
#      exactly as the app runs it for Windows machines; the app has no Linux equivalent);
#   4. shut the VM down GRACEFULLY (virsh shutdown; disks and definition are kept).
#   retire-duplicate.sh DUPLICATE COUNTERPART [GROUP]
set -euo pipefail
. "$(dirname "$0")/env.sh"
dup=$1 cp=$2 group=${3:-}
case $dup in adk8s-rocky|adk8s-ubuntu20|adk8s-u24|adk8s-u26|adk8s-suse|adk8s-nix) ;; *) echo "refusing $dup (not one of the duplicates)" >&2; exit 2;; esac
exec > >(tee "$CL_DIR/logs/retire-$dup.log") 2>&1
echo "== retire $dup (replaced by $cp)  $(date -u +%FT%TZ)"
[[ $(alogin) == 200 ]] || { echo "webadmin login failed"; exit 1; }
api GET /api/v1/hosts > "$CL_DIR/tmp/hosts.json"
if [[ $cp == adnix-client ]]; then
  vssh root@10.0.11.32 'adcli testjoin --domain=adk8s.internal' || { echo "adnix-client not joined"; exit 1; }
else
  st=$(python3 -c 'import json,sys; h=[x for x in json.load(open(sys.argv[1])) if x["name"]==sys.argv[2]]; print(h[0]["join"] if h else "absent")' "$CL_DIR/tmp/hosts.json" "$cp")
  [[ $st == joined ]] || { echo "$cp is '$st' in the app: not retiring $dup"; exit 1; }
  echo "$cp: joined in the app"
fi
g=$(python3 -c 'import json,sys; h=[x for x in json.load(open(sys.argv[1])) if x["name"]==sys.argv[2]]; print([g for g in h[0]["groups"] if g!="linux_clients"][0] if h else "")' "$CL_DIR/tmp/hosts.json" "$dup")
if [[ -n $g ]]; then
  api DELETE "/api/v1/hosts/$dup?group=${group:-$g}" >/dev/null; echo "app: remove host $dup (group ${group:-$g}) -> $CODE"
  [[ $CODE == 200 ]] || { cat "$CL_DIR/tmp/out"; exit 1; }
else echo "app: $dup not in the inventory"; fi
o=$(DC env ADWIN_CMD=delete ADWIN_NAME="${dup^^}" python3 - < "$REPO/admin/adctl-server/src/adwin.py" 2>&1 || true); echo "AD: $o"
DC samba-tool computer show "${dup^^}" -H /var/lib/samba/private/sam.ldb >/dev/null 2>&1 && { echo "computer ${dup^^} still exists"; exit 1; } || echo "AD: computer ${dup^^} absent"
if [[ $(virsh domstate "$dup") == running ]]; then
  virsh shutdown "$dup" >/dev/null
  for _ in $(seq 1 60); do [[ $(virsh domstate "$dup") == "shut off" ]] && break; sleep 3; done
fi
echo "libvirt: $dup $(virsh domstate "$dup") (disks kept, definition kept)"
