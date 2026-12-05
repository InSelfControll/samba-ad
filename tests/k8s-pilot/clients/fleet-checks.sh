#!/bin/bash
# Fleet-wide checks for the clients of ADK8S.INTERNAL, driven through the K8s adctl app
# and the DC pods (complements checks.sh, which runs per host):
#   apply     Policy -> Apply twice (the app's ansible job over every inventory host);
#             the second run must report changed=0 on every host
#   revoke    carol removed from linux-login-production in the app + "Revoke now" job:
#             refused at once on every production host; re-added + revoke-now: allowed again
#   failover  delete the dc1 pod (NEVER scale), then on every Linux client
#             `sss_cache -E; systemctl restart sssd` and an AD login immediately; Windows:
#             nltest /sc_verify + gpupdate/gpresult while dc1 is gone; wait until the pod is
#             Ready again; the same for dc2
#   unreachable  a deleted DC pod is back on its IP within ~5 s (StatefulSet + fixed macvlan
#             IP), so "failover" barely tests the client side. Here each DC IP is made
#             unreachable FROM THE CLIENT (Linux: blackhole route; Windows: outbound
#             firewall block), then sss_cache -E + restart sssd + login / nltest /sc_reset
#             + gpupdate + gpresult must work through the other DC; the block is removed after
#   fleet-checks.sh [apply] [revoke] [failover] [unreachable]   (default: all four)
set -uo pipefail
. "$(dirname "$0")/env.sh"
exec > >(tee "$CL_DIR/logs/fleet-checks-$(date +%Y%m%dT%H%M).log") 2>&1
pass=0 fail=0
ok() { pass=$((pass+1)); echo "  ok   $*"; }
bad() { fail=$((fail+1)); echo "  FAIL $*"; }
want() { [[ $# -eq 0 ]] && return 0; local x; for x in "${ARGS[@]}"; do [[ $x == "$1" ]] && return 0; done; return 1; }
ARGS=("$@"); [[ ${#ARGS[@]} -eq 0 ]] && ARGS=(apply revoke failover unreachable)
# name address group(production|staging|nixos) login-user
LINUX=(
  "adpilot-rocky  10.0.11.5  production alice"
  "adpilot-u24    10.0.11.35 production alice"
  "adpilot-u26    10.0.11.36 production alice"
  "adpilot-ubuntu 10.0.11.6  staging    dave"
  "adpilot-suse   10.0.11.33 staging    dave"
  "adnix-client   10.0.11.32 nixos      alice"
  "adk8s-client   $CLIENT    production alice"
)
WIN=("adpilot-win10" "adpilot-win10b")
W=$REPO/tests/vm-pilot
[[ $(alogin) == 200 ]] || { echo "webadmin login failed"; exit 1; }
echo "fleet checks $(date -u +%FT%TZ): ${ARGS[*]}"

if want apply; then
  echo "== Policy -> Apply (twice)"
  api GET /api/v1/hosts | python3 -c 'import json,sys; [print("   inventory:", h["name"], [g for g in h["groups"] if g!="linux_clients"], h["join"]) for h in json.load(sys.stdin)]'
  for run in 1 2; do
    JID=$(api POST /api/v1/policy/apply | jq_ 'd["job"]["id"]'); st=$(wait_job "$JID")
    rec=$(job_out "$JID" | grep -E '^[a-z0-9-]+ +: ok=')
    echo "$rec" | sed 's/^/   run '"$run"': /'
    if [[ $run == 2 ]]; then
      [[ $st == succeeded && -n $rec && -z $(echo "$rec" | grep -vE 'changed=0 .*failed=0') ]] && ok "second apply ($JID): changed=0 failed=0 on every host" || bad "second apply ($JID) $st"
    else [[ $st == succeeded ]] && ok "first apply ($JID) succeeded" || bad "first apply ($JID) $st"; fi
  done
fi

if want revoke; then
  echo "== revoke now (carol, linux-login-production)"
  PROD=(); for l in "${LINUX[@]}"; do set -- $l; [[ $3 == production ]] && PROD+=("$1:$2"); done
  for p in "${PROD[@]}"; do o=$(ulogin carol "${p#*:}" 'echo LOGIN-OK'); [[ $o == *LOGIN-OK* ]] && echo "   before: carol logs in on ${p%%:*}" || echo "   before: carol NOT able on ${p%%:*}: $(echo "$o" | tail -1)"; done
  api DELETE /api/v1/groups/linux-login-production/members/carol >/dev/null; [[ $CODE == 200 ]] && ok "app: carol removed from linux-login-production" || bad "remove member -> $CODE"
  t0=$(date +%s)
  JID=$(api POST /api/v1/users/carol/revoke-now '{"groups":["linux-login-production"]}' | jq_ 'd["job"]["id"]'); st=$(wait_job "$JID")
  [[ $st == succeeded ]] && ok "revoke-now job $JID succeeded ($(( $(date +%s) - t0 )) s)" || { bad "revoke-now $JID $st"; job_out "$JID" | tail -15; }
  job_out "$JID" | grep -E '^[a-z0-9-]+ +: ok=' | sed 's/^/   /'
  for p in "${PROD[@]}"; do o=$(ulogin carol "${p#*:}" 'echo LOGIN-OK'); [[ $o != *LOGIN-OK* ]] && ok "carol refused on ${p%%:*} right after revoke-now ($(( $(date +%s) - t0 )) s after the removal)" || bad "carol still logs in on ${p%%:*}"; sleep 16; done
  api POST /api/v1/groups/linux-login-production/members '{"member":"carol"}' >/dev/null; [[ $CODE == 200 ]] && ok "app: carol re-added" || bad "re-add -> $CODE"
  JID=$(api POST /api/v1/users/carol/revoke-now '{"groups":["linux-login-production"]}' | jq_ 'd["job"]["id"]'); st=$(wait_job "$JID")
  for p in "${PROD[@]}"; do o=$(ulogin carol "${p#*:}" 'echo LOGIN-OK'); [[ $o == *LOGIN-OK* ]] && ok "carol allowed again on ${p%%:*} (cache refresh $JID)" || bad "carol not restored on ${p%%:*}: $(echo "$o" | tail -1)"; done
fi

dc_ready() { k -n samba-ad get pod "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null; }
if want failover; then
  for dc in dc1 dc2; do
    pod=samba-dc-$dc-0; other=$([[ $dc == dc1 ]] && echo dc2 || echo dc1)
    echo "== failover: delete pod $pod (replicas untouched)"
    uid0=$(k -n samba-ad get pod $pod -o jsonpath='{.metadata.uid}')
    k -n samba-ad delete pod $pod --wait=false >/dev/null && ok "kubectl delete pod $pod ($(k -n samba-ad get sts samba-dc-$dc -o jsonpath='{.spec.replicas}') replica, unchanged)" || bad "delete $pod"
    sleep 3; echo "   $pod Ready=$(dc_ready $pod)"
    for l in "${LINUX[@]}"; do
      set -- $l; n=$1 a=$2 u=$4
      vssh root@"$a" 'sss_cache -E; systemctl restart sssd' </dev/null >/dev/null 2>&1
      o=$(ulogin "$u" "$a" 'echo LOGIN-OK; id -u')
      [[ $o == *LOGIN-OK* ]] && ok "$n: sss_cache -E + restart sssd, $u logs in at once with $dc down (pod Ready=$(dc_ready $pod))" || bad "$n: $u login with $dc down: $(echo "$o" | grep -v '^$' | tail -1)"
    done
    for v in "${WIN[@]}"; do
      o=$(WINVM=$v WINEXEC_WAIT=180 "$W/winexec.py" "nltest /sc_verify:$DOMAIN | Select-String 'Trusted DC Name|Status = '; gpupdate /force | Select-String 'Computer Policy'; gpresult /scope computer /r | Select-String 'applied from'" 2>&1)
      echo "$o" | grep -v '^$' | sed "s/^/   $v: /"
      [[ $o == *NERR_Success* && $o == *"completed successfully"* ]] && ok "$v: secure channel + gpupdate with $dc down ($(echo "$o" | grep -o 'applied from: *[a-z0-9.]*' | tr -s ' '))" || bad "$v with $dc down"
    done
    for _ in $(seq 1 60); do u1=$(k -n samba-ad get pod $pod -o jsonpath='{.metadata.uid}' 2>/dev/null); [[ $u1 != "$uid0" && $(dc_ready $pod) == True ]] && break; sleep 10; done
    [[ $(dc_ready $pod) == True ]] && ok "$pod recreated by the StatefulSet and Ready again" || bad "$pod not Ready"
    ip=$(k -n samba-ad exec $pod -c samba -- ip -4 -br addr show 2>/dev/null | awk '$1 ~ /^net|^eth/ {print $3}' | tr '\n' ' '); echo "   $pod addresses: $ip"
  done
fi
if want unreachable; then
  for dcip in "$DC1_IP:dc1:$DC2_IP:dc2" "$DC2_IP:dc2:$DC1_IP:dc1"; do
    IFS=: read ip dc oip odc <<<"$dcip"
    echo "== $dc ($ip) unreachable from the clients"
    for l in "${LINUX[@]}"; do
      set -- $l; n=$1 a=$2 u=$4
      vssh root@"$a" "ip route add blackhole $ip/32 && sss_cache -E && systemctl restart sssd" </dev/null >/dev/null 2>&1
      t=$(vssh root@"$a" "timeout 3 bash -c '</dev/tcp/$ip/389' 2>/dev/null && echo open || echo blocked" </dev/null 2>/dev/null)
      o=$(ulogin "$u" "$a" 'echo LOGIN-OK')
      srv=$(vssh root@"$a" "sssctl domain-status $DOMAIN --active-server 2>/dev/null | grep -i 'AD Domain Controller' | head -1" </dev/null 2>/dev/null)
      vssh root@"$a" "ip route del blackhole $ip/32; sss_cache -E; systemctl restart sssd" </dev/null >/dev/null 2>&1
      [[ $t == blocked && $o == *LOGIN-OK* ]] && ok "$n: $dc blocked ($ip:389 $t), $u logs in through $odc (${srv:-sssctl n/a})" || bad "$n: $dc blocked ($t): $(echo "$o" | grep -v '^$' | tail -1)"
    done
    for v in "${WIN[@]}"; do
      o=$(WINVM=$v WINEXEC_WAIT=240 "$W/winexec.py" "New-NetFirewallRule -DisplayName adk8s-block-$dc -Direction Outbound -RemoteAddress $ip -Action Block | Out-Null; ipconfig /flushdns | Out-Null; 'reach ' + (Test-NetConnection $ip -Port 389 -InformationLevel Quiet -WarningAction SilentlyContinue); nltest /sc_reset:$DOMAIN | Select-String 'Trusted DC Name|Status = '; gpupdate /force | Select-String 'Computer Policy'; gpresult /scope computer /r | Select-String 'applied from'; Remove-NetFirewallRule -DisplayName adk8s-block-$dc" 2>&1)
      echo "$o" | grep -v '^$' | sed "s/^/   $v: /"
      [[ $o == *"reach False"* && $o == *"\\\\$odc.$DOMAIN"* && $o == *NERR_Success* && $o == *"completed successfully"* && $o == *"applied from: *$odc"* || $o == *"reach False"* && $o == *"$odc.$DOMAIN"* && $o == *NERR_Success* && $o == *"completed successfully"* ]] \
        && ok "$v: $dc blocked, secure channel reset to $odc, gpupdate ok ($(echo "$o" | grep -o 'applied from: *[a-z0-9.]*' | tr -s ' '))" || bad "$v with $dc blocked"
    done
  done
fi
echo "== fleet: $pass ok, $fail FAIL"
exit $((fail > 0))
