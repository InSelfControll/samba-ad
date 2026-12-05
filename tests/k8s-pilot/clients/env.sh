# Shared settings for the client VMs of the Kubernetes-hosted domain ADK8S.INTERNAL
# (source me). Builds on ../env.sh (libvirt URI, kubectl wrapper, DC addresses).
CL_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$CL_DIR/../env.sh"
BASE=${BASE:-https://10.0.11.2:8443}          # adctl web admin of the K8s domain
SEC=$PILOT_DIR/secrets                        # git-ignored: user_<name>, user_webadmin, kubeconfig …
VM_IMAGES=$REPO/tests/vm-pilot/images         # downloaded + checksum-verified cloud images
mkdir -p "$CL_DIR/tmp" "$CL_DIR/logs" "$CL_DIR/seeds" "$CL_DIR/xml"
# The client VMs: name  os  MAC (52:54:00:ad:02:xx, so they can be found)  inventory group
# production: Rocky 9, Ubuntu 24.04, Ubuntu 26.04 (current releases, full policy incl. sudo + /srv/app)
# staging:    Ubuntu 20.04, openSUSE Leap 15.6 (older/other distributions: login via linux-login-all only)
CLIENTS=(
  "adk8s-rocky    rocky9    52:54:00:ad:02:01 production"
  "adk8s-ubuntu20 ubuntu20  52:54:00:ad:02:02 staging"
  "adk8s-u24      ubuntu24  52:54:00:ad:02:03 production"
  "adk8s-u26      ubuntu26  52:54:00:ad:02:04 production"
  "adk8s-suse     suse156   52:54:00:ad:02:05 staging"
)
NIX_MAC=52:54:00:ad:02:06
WIN_MAC=52:54:00:ad:02:30
client_group() { local l; for l in "${CLIENTS[@]}"; do set -- $l; [[ $1 == "$name" ]] && { echo "$4"; return; }; done; }
client_mac()   { local l; for l in "${CLIENTS[@]}"; do set -- $l; [[ $1 == "$name" ]] && { echo "$3"; return; }; done; }
# ---- adctl API (webadmin; password from the secrets file on stdin, never argv) ----
CJ=$CL_DIR/tmp/cj CSRF=$CL_DIR/tmp/csrf
alogin() {
  python3 -c 'import json,sys; print(json.dumps({"username":"webadmin","password":open(sys.argv[1]).read().rstrip("\r\n")}))' "$SEC/user_webadmin" \
    | curl -sk -c "$CJ" -o "$CL_DIR/tmp/login.json" -w '%{http_code}' -H 'content-type: application/json' -d @- "$BASE/api/v1/login"
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("csrf_token",""))' "$CL_DIR/tmp/login.json" > "$CSRF"
}
api() { # METHOD PATH [BODY-or-@file] -> body on stdout; $CODE
  local a=(-sk -b "$CJ" -X "$1" -H "X-CSRF-Token: $(cat "$CSRF")" -H 'content-type: application/json' -o "$CL_DIR/tmp/out" -w '%{http_code}')
  [[ -n ${3:-} ]] && a+=(-d "$3")
  CODE=$(curl "${a[@]}" "$BASE$2"); cat "$CL_DIR/tmp/out"
}
jq_() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" 2>/dev/null; }
wait_job() { local st; for _ in $(seq 1 400); do st=$(api GET "/api/v1/jobs/$1" | jq_ 'd["status"]'); [[ $st == running ]] || { echo "$st"; return; }; sleep 3; done; echo timeout; }
job_out() { api GET "/api/v1/jobs/$1" | python3 -c 'import json,sys; print("\n".join(json.load(sys.stdin)["output"]))'; }
# ---- DC pod commands ----
DC() { k -n samba-ad exec -i samba-dc-dc1-0 -c samba -- "$@"; }
DC2() { k -n samba-ad exec -i samba-dc-dc2-0 -c samba -- "$@"; }
# password login over a pty (tests/k8s-pilot/pwssh.py), password from secrets/user_<name>
ulogin() { # USER HOST 'cmd' [prompts]
  timeout 120 "$PILOT_DIR/pwssh.py" --prompts "${4:-1}" "$1@$2" "$SEC/user_$1" "$3" 2>&1 | grep -v 'Permanently added'; }
