#!/bin/bash
# Pilot C03: stop samba-dc on adpilot-dc1, restart SSSD (cache emptied) on a
# client, log in at once as an AD user over SSH (password via sshpass -e, from
# secrets/), time it; then start dc1 again. Usage: failover_pilot.sh [iterations=3]
set -uo pipefail
cd "$(dirname "$0")"
N=${1:-3}; fails=0
SSHO=(-o PreferredAuthentications=keyboard-interactive -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=25 -o LogLevel=ERROR)
login() { SSHPASS="$(tr -d '\r\n' < secrets/user_alice)" sshpass -e ssh "${SSHO[@]}" alice@"$1" 'echo LOGIN-OK' 2>/dev/null; }
echo "# pilot failover: samba-dc stopped on adpilot-dc1, sssd restarted on the client, immediate login $(date -u +%FT%TZ)"
for i in $(seq 1 "$N"); do
  ./vssh root@10.0.11.7 'systemctl stop samba-dc.service' || { echo "cannot stop dc1"; exit 1; }
  for h in 10.0.11.5 10.0.11.6; do ./vssh root@$h 'sss_cache -E; systemctl restart sssd' >/dev/null 2>&1; done
  for h in 10.0.11.5 10.0.11.6; do
    t0=$(date +%s.%N); r=$(login $h); dt=$(printf '%.1f' "$(echo "$(date +%s.%N) - $t0" | bc)")
    if [[ $r == *LOGIN-OK* ]]; then echo "iter $i  dc1 down  alice@$h  OK    ${dt}s"; else echo "iter $i  dc1 down  alice@$h  FAIL  ${dt}s"; fails=$((fails+1)); fi
  done
  ./vssh root@10.0.11.7 'systemctl start samba-dc.service; for i in $(seq 1 40); do podman exec samba-dc dc-health >/dev/null 2>&1 && exit 0; sleep 3; done; exit 1' || echo "dc1 not healthy again"
  sleep 5
done
echo "failed logins: $fails of $((N*2))"
