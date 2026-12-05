#!/bin/bash
# OU-move safety on the pilot (docs/linux-clients.md#access-provider): move the
# login group linux-login-production to another OU through adctl, prove that
# adctl re-applies the policy to the affected hosts by itself, that their
# ad_access_filter follows the new DN and that alice still logs in; then move
# it back the same way.   ou_move_login_group.sh [client-ip ...]
set -uo pipefail
cd "$(dirname "$0")"
HOSTS=("$@"); (( ${#HOSTS[@]} )) || HOSTS=(10.0.11.35 10.0.11.36)
# shellcheck source=/dev/null
. ./pilotapi.sh
plogin >/dev/null
OU="AccessTest$(date +%H%M%S)"
job_of() { python3 -c 'import json,re,sys; t=open(sys.argv[1]).read(); d=json.loads(t[:t.rfind("[")]); m=[x for x in d["messages"] if "re-apply job" in x]; print(re.search(r"job (\S+) started", m[0]).group(1) if m else "")' "$1"; }
msgs() { python3 -c 'import json,sys; t=open(sys.argv[1]).read(); print(" | ".join(json.loads(t[:t.rfind("[")])["messages"]))' "$1"; }
login() { timeout 60 ../k8s-pilot/pwssh.py "alice@$1" secrets/user_alice 'echo LOGIN-OK' 2>&1 | grep -c LOGIN-OK; }
filt() { ./vssh root@"$1" "grep -o 'CN=linux-login-production,[^)]*' /etc/sssd/conf.d/50-ad-access-filter.conf 2>/dev/null || grep -o 'CN=linux-login-production,[^)]*' /var/lib/sssd/sssd.conf" 2>/dev/null | head -1; }
dn_dc() { ./vssh root@10.0.11.7 "podman exec samba-dc ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=linux-login-production)' dn" 2>/dev/null | sed -n 's/^dn: //p'; }

echo "before: AD DN $(dn_dc)"; for h in "${HOSTS[@]}"; do echo "  $h filter: $(filt "$h")  alice login: $(login "$h")"; done
t0=$(date +%s)
papi POST /api/v1/ous "{\"name\":\"$OU\",\"description\":\"access-provider OU-move test\"}" > tmp/mv0.out; echo "OU=$OU created [$PCODE]"
papi POST /api/v1/move "{\"kind\":\"group\",\"names\":[\"linux-login-production\"],\"target\":\"OU=$OU\"}" > tmp/mv1.out
echo "move -> OU=$OU [$PCODE]: $(msgs tmp/mv1.out)"
J1=$(job_of tmp/mv1.out); [[ -n $J1 ]] || { echo "NO RE-APPLY JOB"; exit 1; }
st=$(pjob_wait "$J1"); echo "re-apply job $J1: $st after $(( $(date +%s) - t0 ))s"; pjob_out "$J1" | grep -E "^adpilot"
echo "after move: AD DN $(dn_dc)"; for h in "${HOSTS[@]}"; do echo "  $h filter: $(filt "$h")  alice login: $(login "$h")"; done
t0=$(date +%s)
papi POST /api/v1/move '{"kind":"group","names":["linux-login-production"],"target":"CN=Users"}' > tmp/mv2.out
echo "move back -> CN=Users [$PCODE]: $(msgs tmp/mv2.out)"
J2=$(job_of tmp/mv2.out); [[ -n $J2 ]] || { echo "NO RE-APPLY JOB"; exit 1; }
st=$(pjob_wait "$J2"); echo "re-apply job $J2: $st after $(( $(date +%s) - t0 ))s"; pjob_out "$J2" | grep -E "^adpilot"
echo "after move back: AD DN $(dn_dc)"; for h in "${HOSTS[@]}"; do echo "  $h filter: $(filt "$h")  alice login: $(login "$h")"; done
papi DELETE "/api/v1/ous?ou=$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "OU=$OU")" > tmp/mv3.out; echo "OU=$OU deleted [$PCODE]"
papi GET '/api/v1/audit?limit=30' | python3 -c 'import json,sys; t=sys.stdin.read(); a=[e for e in json.loads(t[:t.rfind("[")]) if e["action"]=="job.policy_apply" and "login group DN changed" in e.get("detail","")]; print("audit job.policy_apply (login group DN changed):", len(a))'
