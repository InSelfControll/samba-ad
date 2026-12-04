#!/bin/bash
# C03 scenario, repeated: one DC stopped, SSSD restarted with an emptied cache
# on both clients, then a password login IMMEDIATELY (no settle time).
#   tests/failover-measure.sh [iterations=10]
# Prints one line per login: iteration, stopped DC, client, result, seconds.
# The SSH target is an IP address: the login time then is the client's SSSD
# and PAM, not the DNS resolver of the machine the test connects from.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
N=${1:-10}
# reuse the acceptance helpers without running the suite
source <(sed -n '/^# ---- helpers/,/^# ---- Phase A/p' "$HERE/acceptance.sh")
STATE=$HERE/lab/state DOMAIN=ad.example.com
setup_ssh_origin client3 >/dev/null 2>&1
fails=0
for i in $(seq 1 "$N"); do
  down=dc1; (( i % 2 == 0 )) && down=dc2
  dc_stop $down
  for c in client1 client2; do podman exec $c sh -c 'sss_cache -E; systemctl restart sssd' >/dev/null 2>&1; done
  for pair in alice:client1:10.89.250.21 bob:client2:10.89.250.22; do
    IFS=: read -r u c ip <<<"$pair"; t0=$(date +%s.%N)
    r=$(ssh_as client3 $u $ip 'echo LOGIN-OK')
    dt=$(printf '%.1f' "$(echo "$(date +%s.%N) - $t0" | bc)")
    if [[ $r == *LOGIN-OK* ]]; then echo "iter $i  $down down  $u@$c  OK    ${dt}s"
    else echo "iter $i  $down down  $u@$c  FAIL  ${dt}s  $(echo "$r" | tail -1)"; fails=$((fails+1)); fi
  done
  dc_start $down
  podman exec $down sh -c 'for i in $(seq 1 40); do dc-health >/dev/null 2>&1 && exit 0; sleep 3; done; exit 1' || echo "iter $i: $down did not become healthy"
  sleep 5
done
echo "failed logins: $fails of $((N*2))"
(( fails == 0 ))
