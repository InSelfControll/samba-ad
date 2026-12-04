#!/bin/bash
# Group-membership propagation to NEW SSH sessions on the pilot clients.
#   revoke_measure.sh <label> <trials> <idle|session> [hosts...]
# Toggles dave's membership of linux-app-writers on the PDC emulator (adpilot-dc1)
# and measures, per host and per direction, how long until a fresh password
# login shows the new state in `id -G`.
#   idle     dave has no other session on the host (the earlier measurement)
#   session  dave keeps one SSH session open on the host during the whole run,
#            the normal situation of a user who is being revoked
# One line per (trial, direction, host). Timeout per trial: 420 s.
set -uo pipefail
cd "$(dirname "$0")"
LABEL=$1 TRIALS=$2 MODE=$3; shift 3
HOSTS=("$@"); (( ${#HOSTS[@]} )) || HOSTS=(10.0.11.5 10.0.11.6)
GRP=linux-app-writers U=dave GID_=200007
SSHO=(-o PreferredAuthentications=keyboard-interactive -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o LogLevel=ERROR)
pw(){ tr -d '\r\n' < secrets/user_dave; }
sess(){ SSHPASS="$(pw)" sshpass -e ssh "${SSHO[@]}" $U@"$1" 'id -G' 2>/dev/null; }
member(){ ./vssh root@10.0.11.7 "podman exec samba-dc adposix member $1 $GRP $U" >/dev/null 2>&1; }
bound(){ ./vssh root@"$1" "sssctl domain-status adpilot.internal 2>/dev/null | sed -n 's/^AD Domain Controller: //p'; cat /var/lib/sss/pubconf/kdcinfo.* 2>/dev/null | head -1" | tr '\n' ' '; }
OUT=$(mktemp -d /tmp/revmeasure.XXXXXX); HOLD=()
if [[ $MODE == session ]]; then
  for h in "${HOSTS[@]}"; do SSHPASS="$(pw)" sshpass -e ssh "${SSHO[@]}" -o ServerAliveInterval=30 $U@"$h" 'sleep 86400' & HOLD+=($!); done
  sleep 5
fi
trap 'kill "${HOLD[@]}" 2>/dev/null; rm -rf "$OUT"' EXIT
echo "# $LABEL: mode=$MODE trials=$TRIALS hosts=${HOSTS[*]} $(date -u +%FT%TZ)"
for h in "${HOSTS[@]}"; do echo "# $h: sssd $(./vssh root@$h 'sssd --version') bound to: $(bound $h)"; done
poll(){ # host want(0|1) t0 file
  local cur
  for _ in $(seq 1 140); do
    if sess "$1" | tr ' ' '\n' | grep -qx "$GID_"; then cur=1; else cur=0; fi
    if [[ $cur == "$2" ]]; then echo "$(( $(date +%s) - $3 ))" > "$4"; return; fi
    sleep 3
  done
  echo timeout > "$4"
}
for dir in remove add; do
  for t in $(seq 1 "$TRIALS"); do
    # opposite state first, visible everywhere before the timed change
    if [[ $dir == add ]]; then member remove; pre=0; else member add; pre=1; fi
    P=(); for h in "${HOSTS[@]}"; do poll "$h" $pre "$(date +%s)" "$OUT/pre.$h" & P+=($!); done; wait "${P[@]}"
    sleep $(( RANDOM % 12 + 6 ))
    member $dir; T0=$(date +%s); want=0; [[ $dir == add ]] && want=1
    P=(); for h in "${HOSTS[@]}"; do poll "$h" $want "$T0" "$OUT/r.$h" & P+=($!); done; wait "${P[@]}"
    for h in "${HOSTS[@]}"; do echo "$dir trial $t $h $(cat "$OUT/r.$h") s (pre-state settled in $(cat "$OUT/pre.$h") s)"; done
  done
done
member remove
for h in "${HOSTS[@]}"; do echo "# $h bound at end: $(bound $h)"; done
echo DONE
