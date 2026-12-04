#!/bin/bash
# Lab: how long until a NEW SSH session reflects a group membership change.
#   tests/revocation-measure.sh [trials=10] [idle|session] [poll-seconds=1]
# Toggles carol's membership of a scratch group on dc1 and logs in to client1
# (Rocky 9) and client2 (Debian 13) until `id -G` in the new session shows the
# new state. `session` keeps one SSH session of carol open on both clients for
# the whole run (the normal situation of a user who is being revoked).
# The first login happens immediately after the change, which is the worst
# case for every cache between the DC and the session.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
N=${1:-10} MODE=${2:-idle} POLL=${3:-1}
source <(sed -n '/^# ---- helpers/,/^# ---- Phase A/p' "$HERE/acceptance.sh")
STATE=$HERE/lab/state DOMAIN=ad.example.com
setup_ssh_origin client3 >/dev/null 2>&1
G=linux-scratch U=carol
adposix group ensure $G >/dev/null
GID_=$(dc_exec sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=$G)' gidNumber 2>/dev/null | sed -n 's/^gidNumber: //p'")
declare -A IP=([client1]=10.89.250.21 [client2]=10.89.250.22)
sees() { ssh_as client3 $U "${IP[$1]}" 'id -G' | tr ' ' '\n' | grep -qx "$GID_"; }
HOLD=()
if [[ $MODE == session ]]; then
  for c in client1 client2; do ssh_as client3 $U "${IP[$c]}" 'sleep 3600' & HOLD+=($!); done; sleep 4
fi
trap 'kill "${HOLD[@]}" 2>/dev/null; podman exec client3 pkill -f "sleep 3600" 2>/dev/null; adposix member remove $G $U >/dev/null 2>&1' EXIT
echo "# mode=$MODE trials=$N poll=${POLL}s window=$(podman exec client1 sh -c "sed -n 's/^# (\([0-9]*\) s).*/\1/p; s/.*sssd_revocation_window\$//p' /etc/sssd/sssd.conf" | head -1)"
for c in client1 client2; do echo "# $c: sssd $(podman exec $c sssd --version), $(podman exec $c sh -c "grep -E '^(entry_cache_timeout|memcache_timeout|pam_id_timeout|pam_initgroups_scheme|pac_lifetime|ad_server)' /etc/sssd/sssd.conf | tr '\n' ';'")"; done
poll() { # client want t0 file
  local cur
  for _ in $(seq 1 400); do
    if sees "$1"; then cur=1; else cur=0; fi
    if [[ $cur == "$2" ]]; then printf '%.1f\n' "$(echo "$(date +%s.%N) - $3" | bc)" > "$4"; return; fi
    sleep "$POLL"
  done
  echo timeout > "$4"
}
T=$(mktemp -d /tmp/revmeasure.XXXXXX)
for dir in remove add; do
  for t in $(seq 1 "$N"); do
    if [[ $dir == add ]]; then adposix member remove $G $U >/dev/null; pre=0; else adposix member add $G $U >/dev/null; pre=1; fi
    P=(); for c in client1 client2; do poll $c $pre "$(date +%s.%N)" "$T/pre.$c" & P+=($!); done; wait "${P[@]}"
    sleep $(( RANDOM % 8 + 7 ))
    adposix member $dir $G $U >/dev/null; t0=$(date +%s.%N); want=0; [[ $dir == add ]] && want=1
    P=(); for c in client1 client2; do poll $c $want "$t0" "$T/r.$c" & P+=($!); done; wait "${P[@]}"
    echo "$dir trial $t  client1 $(cat "$T/r.client1") s  client2 $(cat "$T/r.client2") s"
  done
done
rm -rf "$T"
echo DONE
