#!/bin/bash
# Join one Linux client VM to ADK8S.INTERNAL THROUGH THE K8s adctl web app's SSH
# onboarding flow (start -> confirm -> join), exactly as an administrator would in
# the browser, but over the JSON API as webadmin:
#   1. on the VM (over the controller's root key, which cloud-init authorized):
#      create the management user `onboard` with passwordless sudo, like a cloud
#      image's default user, and set a one-time password (chpasswd on stdin);
#   2. POST /api/v1/onboard   name/address/user=onboard/auth=password/groups=[GROUP]
#      -> the pod scans the host key and shows the fingerprints;
#   3. compare them with the VM's real host keys (ssh-keygen -lf on the VM), then
#      POST .../confirm -> the pod pins the key, installs its ed25519 key, detects
#      the OS, bootstraps python3/dig, runs the preflight (SRV, time, DC ports);
#   4. POST .../join -> inventory entry + client playbook from the pod as a job.
#   onboard.sh NAME [GROUP]     (address = the VM's DHCP address via the guest agent)
# Exit 0 only if the job succeeded and the Servers API reports the host "joined".
set -uo pipefail
. "$(dirname "$0")/env.sh"
name=$1; group=${2:-$(client_group)}
[[ -n $group ]] || { echo "no inventory group for $name"; exit 2; }
addr=${ADDR:-$(vm_ip "$name")}; [[ -n $addr ]] || { echo "$name has no 10.0.11.x address yet"; exit 1; }
log=$CL_DIR/logs/onboard-$name.log; exec > >(tee "$log") 2>&1
echo "== onboarding $name ($addr) into inventory group $group via $BASE  $(date -u +%FT%TZ)"
[[ $(alogin) == 200 ]] || { echo "webadmin login failed"; exit 1; }
# a previous attempt may have left the host in the inventory
api GET /api/v1/hosts | python3 -c 'import json,sys; sys.exit(1 if [h for h in json.load(sys.stdin) if h["name"]==sys.argv[1]] else 0)' "$name" \
  || { api DELETE "/api/v1/hosts/$name?group=$group" >/dev/null; echo "   ($name removed from the inventory, left by a previous run)"; }
# 1. management user with a one-time password
pw=$CL_DIR/tmp/onb-$name; (umask 077; python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Onb-"+"".join(secrets.choice(a) for _ in range(16))+"-5k")' > "$pw")
vssh root@"$addr" 'set -e; id onboard >/dev/null 2>&1 || useradd -m -s /bin/bash onboard
  printf "onboard ALL=(ALL) NOPASSWD: ALL\n" > /etc/sudoers.d/onboard.tmp && visudo -cf /etc/sudoers.d/onboard.tmp >/dev/null && install -m 0440 /etc/sudoers.d/onboard.tmp /etc/sudoers.d/onboard && rm -f /etc/sudoers.d/onboard.tmp
  grep -qE "^PasswordAuthentication yes" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || { printf "PasswordAuthentication yes\n" > /etc/ssh/sshd_config.d/10-onboard.conf; systemctl reload sshd 2>/dev/null || systemctl reload ssh; }
  cloud-init status --wait >/dev/null 2>&1 || true' || { echo "client prep failed"; exit 1; }
python3 -c 'import sys; print("onboard:" + open(sys.argv[1]).read().strip())' "$pw" | vssh root@"$addr" chpasswd || { echo "chpasswd failed"; exit 1; }
# 2. start
python3 -c 'import json,sys; print(json.dumps({"name":sys.argv[1],"address":sys.argv[2],"port":22,"user":"onboard","auth":"password","password":open(sys.argv[3]).read().strip(),"groups":[sys.argv[4]]}))' "$name" "$addr" "$pw" "$group" > "$CL_DIR/tmp/ob-$name.json"
api POST /api/v1/onboard "@$CL_DIR/tmp/ob-$name.json" > "$CL_DIR/tmp/ob1-$name.json"; rm -f "$CL_DIR/tmp/ob-$name.json"
[[ $CODE == 201 ]] || { echo "onboard start -> $CODE $(cat "$CL_DIR/tmp/out")"; exit 1; }
OBID=$(jq_ 'd["id"]' < "$CL_DIR/tmp/ob1-$name.json")
echo "start: id $OBID, fingerprints shown by the app:"; jq_ '"\n".join("   "+f for f in d["fingerprints"])' < "$CL_DIR/tmp/ob1-$name.json"
# 3. compare with the VM's real host keys (trust on first use, but verified)
real=$(vssh root@"$addr" 'for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $f; done' | awk '{print $2}' | sort)
shown=$(jq_ '"\n".join(d["fingerprints"])' < "$CL_DIR/tmp/ob1-$name.json" | grep -oE 'SHA256:[A-Za-z0-9+/=]+' | sort)
if [[ -n $shown && $(comm -12 <(echo "$shown") <(echo "$real") | wc -l) -ge 1 && -z $(comm -23 <(echo "$shown") <(echo "$real")) ]]; then echo "host key fingerprints match the VM's keys"; else echo "FINGERPRINT MISMATCH: shown=$shown real=$real"; exit 1; fi
api POST "/api/v1/onboard/$OBID/confirm" > "$CL_DIR/tmp/ob2-$name.json"
echo "confirm -> $CODE: state $(jq_ 'd["state"]' < "$CL_DIR/tmp/ob2-$name.json"), os $(jq_ 'd["os"]["id"]' < "$CL_DIR/tmp/ob2-$name.json") ($(jq_ 'd["os"]["package_manager"]' < "$CL_DIR/tmp/ob2-$name.json")), sudo=$(jq_ 'd["uses_sudo"]' < "$CL_DIR/tmp/ob2-$name.json"), preflight $(jq_ 'sum(1 for c in d["preflight"] if c["ok"])' < "$CL_DIR/tmp/ob2-$name.json")/$(jq_ 'len(d["preflight"])' < "$CL_DIR/tmp/ob2-$name.json") ok"
jq_ '"\n".join("   | "+l for l in d["log"])' < "$CL_DIR/tmp/ob2-$name.json"
[[ $CODE == 200 && $(jq_ 'd["state"]' < "$CL_DIR/tmp/ob2-$name.json") == ready ]] || { echo "confirm failed: $(jq_ 'd["error"]' < "$CL_DIR/tmp/ob2-$name.json")"; exit 1; }
# 4. join
api POST "/api/v1/onboard/$OBID/join" > "$CL_DIR/tmp/ob3-$name.json"
[[ $CODE == 202 ]] || { echo "join -> $CODE $(cat "$CL_DIR/tmp/out")"; exit 1; }
JID=$(jq_ 'd["job"]["id"]' < "$CL_DIR/tmp/ob3-$name.json"); echo "join job $JID started"
st=$(wait_job "$JID"); job_out "$JID" | grep -E "PLAY RECAP|failed=|fatal:|ERROR|TASK \[.*(join|sssd|breakglass)" | tail -12
echo "job $JID: $st"
rm -f "$pw"
[[ $st == succeeded ]] || { job_out "$JID" | tail -40; exit 1; }
api GET /api/v1/hosts | python3 -c 'import json,sys; h=[x for x in json.load(sys.stdin) if x["name"]==sys.argv[1]][0]; print("Servers API:", h["join"], "·", h["join_detail"], "· probe", h["probe"], "· login groups", h["effective"]["Ok"]["login_groups"]); sys.exit(0 if h["join"]=="joined" else 1)' "$name"
